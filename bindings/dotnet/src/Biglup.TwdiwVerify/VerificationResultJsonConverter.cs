/*
 * \file VerificationResultJsonConverter.cs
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
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Biglup.TwdiwVerify;

/// <summary>
/// Writes a result as JSON in the form that is safe to log.
/// </summary>
/// <remarks>
/// A result is written as an object with <c>type</c>, <c>valid</c>, <c>error</c> and <c>error_code</c>, such as
/// <c>{"type":"CredentialResult","valid":true,"error":"TWDIW_SUCCESS","error_code":0}</c>. That is not the
/// document of the library, which <see cref="VerificationResult.GetJson"/> gives. The results name this
/// converter themselves, so <see cref="JsonSerializer"/> uses it without being told to. A result cannot be read
/// from JSON.
/// </remarks>
public sealed class VerificationResultJsonConverter : JsonConverterFactory
{
    /// <summary>
    /// Tells whether a type is a result.
    /// </summary>
    /// <param name="typeToConvert">The type.</param>
    /// <returns>True for <see cref="VerificationResult"/> and the three kinds of result.</returns>
    public override bool CanConvert(Type typeToConvert)
    {
        return typeof(VerificationResult).IsAssignableFrom(typeToConvert);
    }

    /// <summary>
    /// Makes the converter of one kind of result.
    /// </summary>
    /// <param name="typeToConvert">The kind of result.</param>
    /// <param name="options">The options of the serializer, which are not used.</param>
    /// <returns>The converter.</returns>
    public override JsonConverter CreateConverter(Type typeToConvert, JsonSerializerOptions options)
    {
        if (typeToConvert == typeof(CredentialResult))
        {
            return new Redacting<CredentialResult>();
        }

        if (typeToConvert == typeof(PresentationResult))
        {
            return new Redacting<PresentationResult>();
        }

        if (typeToConvert == typeof(StatusListResult))
        {
            return new Redacting<StatusListResult>();
        }

        return new Redacting<VerificationResult>();
    }

    /// <summary>
    /// The converter of one kind of result.
    /// </summary>
    /// <typeparam name="T">The kind of result.</typeparam>
    private sealed class Redacting<T> : JsonConverter<T>
        where T : VerificationResult
    {
        /// <summary>
        /// Refuses to read a result, which only the library makes.
        /// </summary>
        /// <param name="reader">The reader, which is not used.</param>
        /// <param name="typeToConvert">The kind of result.</param>
        /// <param name="options">The options of the serializer, which are not used.</param>
        /// <returns>Nothing: the method always throws.</returns>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override T Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            throw new NotSupportedException("A result of Biglup.TwdiwVerify cannot be read from JSON.");
        }

        /// <summary>
        /// Writes the form of a result that is safe to log.
        /// </summary>
        /// <param name="writer">The writer.</param>
        /// <param name="value">The result.</param>
        /// <param name="options">The options of the serializer, which are not used.</param>
        public override void Write(Utf8JsonWriter writer, T value, JsonSerializerOptions options)
        {
            writer.WriteStartObject();
            writer.WriteString("type", value.GetType().Name);
            writer.WriteBoolean("valid", value.Valid);
            writer.WriteString("error", value.ErrorName);
            writer.WriteNumber("error_code", value.ErrorCode);
            writer.WriteEndObject();
        }
    }
}
