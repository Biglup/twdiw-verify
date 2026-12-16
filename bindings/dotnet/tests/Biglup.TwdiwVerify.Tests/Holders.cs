/*
 * \file Holders.cs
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

namespace Biglup.TwdiwVerify.Tests;

/// <summary>
/// Holds a value in a public property.
/// </summary>
/// <typeparam name="T">The type of the value.</typeparam>
internal sealed class PublicPropertyHolder<T>
{
    /// <summary>
    /// Creates the holder.
    /// </summary>
    /// <param name="result">The value.</param>
    internal PublicPropertyHolder(T result)
    {
        Result = result;
    }

    /// <summary>Gets a number next to the value.</summary>
    public int Count { get; } = 1;

    /// <summary>Gets the value.</summary>
    public T Result { get; }
}

/// <summary>
/// Holds a value in a public field.
/// </summary>
/// <typeparam name="T">The type of the value.</typeparam>
internal sealed class PublicFieldHolder<T>
{
    /// <summary>The value.</summary>
    public readonly T Result;

    /// <summary>
    /// Creates the holder.
    /// </summary>
    /// <param name="result">The value.</param>
    internal PublicFieldHolder(T result)
    {
        Result = result;
    }
}

/// <summary>
/// Holds a value in a private field.
/// </summary>
/// <typeparam name="T">The type of the value.</typeparam>
internal sealed class PrivateFieldHolder<T>
{
    /// <summary>The value.</summary>
    private readonly T _result;

    /// <summary>
    /// Creates the holder.
    /// </summary>
    /// <param name="result">The value.</param>
    internal PrivateFieldHolder(T result)
    {
        _result = result;
    }

    /// <summary>
    /// Tells whether the holder holds a value.
    /// </summary>
    /// <param name="result">The value.</param>
    /// <returns>True when it is the value the holder was created with.</returns>
    internal bool Holds(T result)
    {
        return ReferenceEquals(_result, result);
    }
}

/// <summary>
/// Holds a result in a property of the type every result derives from.
/// </summary>
internal sealed class BasePropertyHolder
{
    /// <summary>
    /// Creates the holder.
    /// </summary>
    /// <param name="result">The result.</param>
    internal BasePropertyHolder(VerificationResult result)
    {
        Result = result;
    }

    /// <summary>Gets the result.</summary>
    public VerificationResult Result { get; }
}

/// <summary>
/// Holds a value in a property of type <see cref="object"/>.
/// </summary>
internal sealed class ObjectPropertyHolder
{
    /// <summary>
    /// Creates the holder.
    /// </summary>
    /// <param name="value">The value.</param>
    internal ObjectPropertyHolder(object value)
    {
        Value = value;
    }

    /// <summary>Gets the value.</summary>
    public object Value { get; }
}

/// <summary>
/// Holds a value behind a function, as a closure does.
/// </summary>
internal sealed class ClosureHolder
{
    /// <summary>The function that gives the value.</summary>
    private readonly Func<byte[]> _open;

    /// <summary>
    /// Creates the holder.
    /// </summary>
    /// <param name="open">The function that gives the value.</param>
    internal ClosureHolder(Func<byte[]> open)
    {
        _open = open;
    }

    /// <summary>
    /// Gets the value.
    /// </summary>
    /// <returns>What the function gives.</returns>
    internal byte[] Open()
    {
        return _open();
    }
}

/// <summary>
/// Holds a value in a record, whose generated text prints every member.
/// </summary>
/// <typeparam name="T">The type of the value.</typeparam>
/// <param name="Result">The value.</param>
/// <param name="Count">A number next to the value.</param>
internal sealed record RecordHolder<T>(T Result, int Count);

/// <summary>
/// Holds a value in a record that is a structure.
/// </summary>
/// <typeparam name="T">The type of the value.</typeparam>
/// <param name="Result">The value.</param>
/// <param name="Count">A number next to the value.</param>
internal readonly record struct RecordStructHolder<T>(T Result, int Count);

/// <summary>
/// A record with what a credential discloses as plain members, which is what must never be made of a result.
/// </summary>
/// <param name="Issuer">The identifier of the issuer.</param>
/// <param name="Holder">The identifier of the holder.</param>
/// <param name="HolderPublicKey">The key of the holder.</param>
/// <param name="Id">The identifier of the credential.</param>
/// <param name="ClaimName">The name of a claim.</param>
/// <param name="ClaimValue">The value of a claim.</param>
/// <param name="OtherClaimValue">The value of another claim.</param>
internal sealed record DisclosingRecord(
    string Issuer,
    string Holder,
    string HolderPublicKey,
    string Id,
    string ClaimName,
    string ClaimValue,
    string OtherClaimValue);
