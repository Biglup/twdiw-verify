/*
 * \file ObjectWalker.cs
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
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Reflection;
using System.Text;

namespace Biglup.TwdiwVerify.Tests;

/// <summary>
/// Walks everything that is reachable from an object the way an object dumper does, and writes it out.
/// </summary>
/// <remarks>
/// The walk follows every instance field of an object, public or not and declared by the type or by a type it
/// derives from, the elements of arrays, and every instance property, public or not, of types outside the core
/// library, whose own state is all in fields. It follows the fields of a delegate, which is how it reaches the
/// object a closure captured, and never invokes one. Static fields are not walked. Every string is written as
/// it is, every byte array as text, as hexadecimal digits, as Base64 and as decimal numbers, and every other
/// simple value with the invariant culture.
/// </remarks>
internal sealed class ObjectWalker
{
    /// <summary>The largest number of objects a walk visits before it gives up.</summary>
    private const int MaxObjects = 200000;

    /// <summary>The fields and the properties that are read: instance members, public or not, of one type.</summary>
    private const BindingFlags Members =
        BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;

    /// <summary>The objects that were visited.</summary>
    private readonly HashSet<object> _visited = new(ReferenceEqualityComparer.Instance);

    /// <summary>What was written.</summary>
    private readonly StringBuilder _text = new();

    /// <summary>The strings that were reached.</summary>
    private readonly List<string> _strings = new();

    /// <summary>The byte arrays that were reached.</summary>
    private readonly List<byte[]> _byteArrays = new();

    /// <summary>
    /// Walks everything that is reachable from an object.
    /// </summary>
    /// <param name="root">The object.</param>
    internal ObjectWalker(object root)
    {
        Walk(root);

        if (_visited.Count >= MaxObjects)
        {
            throw new InvalidOperationException("The walk reached more objects than it visits.");
        }
    }

    /// <summary>Gets everything the walk wrote.</summary>
    internal string Text => _text.ToString();

    /// <summary>Gets the strings the walk reached.</summary>
    internal IReadOnlyList<string> Strings => _strings;

    /// <summary>Gets the byte arrays the walk reached.</summary>
    internal IReadOnlyList<byte[]> ByteArrays => _byteArrays;

    /// <summary>
    /// Writes a byte array in the forms a dumper prints one in.
    /// </summary>
    /// <param name="bytes">The bytes.</param>
    /// <returns>The bytes as text, as hexadecimal digits, as Base64 and as decimal numbers, one form on each line.</returns>
    internal static string RenderBytes(byte[] bytes)
    {
        return string.Join(
            '\n',
            Encoding.UTF8.GetString(bytes),
            Convert.ToHexString(bytes),
            Convert.ToBase64String(bytes),
            string.Join(",", bytes.Select(value => value.ToString(CultureInfo.InvariantCulture))));
    }

    /// <summary>
    /// Tells whether the objects of a type are not walked into: the reflection objects of the runtime, which
    /// describe code and lead to every type that is loaded.
    /// </summary>
    /// <param name="value">The object.</param>
    /// <returns>True for a type, a member, an assembly or a module.</returns>
    private static bool IsReflectionObject(object value)
    {
        return value is Type or MemberInfo or Assembly or Module or ParameterInfo or Pointer;
    }

    /// <summary>
    /// Walks one value.
    /// </summary>
    /// <param name="value">The value, or null.</param>
    private void Walk(object? value)
    {
        if (value is null || _visited.Count >= MaxObjects || IsReflectionObject(value))
        {
            return;
        }

        Type type = value.GetType();

        if (value is string text)
        {
            _strings.Add(text);
            _text.AppendLine(text);

            return;
        }

        if (type.IsPrimitive || type.IsEnum || value is decimal)
        {
            _text.AppendLine(Convert.ToString(value, CultureInfo.InvariantCulture));

            return;
        }

        if (!type.IsValueType && !_visited.Add(value))
        {
            return;
        }

        if (value is byte[] bytes)
        {
            _byteArrays.Add(bytes);
            _text.AppendLine(RenderBytes(bytes));

            return;
        }

        if (value is char[] characters)
        {
            _text.AppendLine(new string(characters));

            return;
        }

        if (value is Array array)
        {
            foreach (object? element in array)
            {
                Walk(element);
            }

            return;
        }

        bool readsProperties = type.Assembly != typeof(object).Assembly;

        for (Type? current = type; current is not null; current = current.BaseType)
        {
            foreach (FieldInfo field in current.GetFields(Members))
            {
                if (!field.FieldType.IsPointer && !field.FieldType.IsByRefLike)
                {
                    Walk(field.GetValue(value));
                }
            }

            if (!readsProperties)
            {
                continue;
            }

            foreach (PropertyInfo property in current.GetProperties(Members))
            {
                if (property.GetMethod is null || property.GetIndexParameters().Length != 0 ||
                    property.PropertyType.IsPointer || property.PropertyType.IsByRefLike)
                {
                    continue;
                }

                object? propertyValue;

                try
                {
                    propertyValue = property.GetValue(value);
                }
                catch (TargetInvocationException)
                {
                    continue;
                }

                Walk(propertyValue);
            }
        }
    }
}
