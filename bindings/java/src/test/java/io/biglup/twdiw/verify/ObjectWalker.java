/*
 * \file ObjectWalker.java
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

import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Walks everything an object leads to through its fields and writes what it finds, the way an object dumper
 * or a builder of {@code toString} texts that works by reflection does.
 *
 * <p>The walk reads every instance field, public or not, of every class of an object up to {@code Object},
 * and goes on from each value it reads. It calls no method of the objects of the binding.
 *
 * <p>It does not follow static fields unless it is told to. The state a class keeps for all its objects is
 * not part of one object, and tools that print an object do not print it.
 *
 * <p>A class of the Java platform is not read by its fields, because the module system refuses that from
 * Java 17 on. Arrays are walked by their elements, and an {@code Iterable}, a {@code Map}, a map entry and
 * an {@code Optional} of the platform by what they hold, which their own methods give. Any other object of
 * the platform is written as the name of its class and is not entered.
 */
final class ObjectWalker {
    /** What was written. */
    private final StringBuilder text = new StringBuilder();

    /** The objects that were reached, so that each is entered once. */
    private final Set<Object> reached = Collections.newSetFromMap(new IdentityHashMap<>());

    /** The classes whose static fields were read. */
    private final Set<Class<?>> classes = Collections.newSetFromMap(new IdentityHashMap<>());

    /** Whether static fields are followed. */
    private final boolean followsStaticFields;

    /**
     * Walks from an object.
     *
     * @param root the object the walk starts from, or null
     * @param followsStaticFields whether the static fields of the classes of the objects on the way are read
     *     as well
     */
    ObjectWalker(Object root, boolean followsStaticFields) {
        this.followsStaticFields = followsStaticFields;

        visit(root);
    }

    /**
     * Writes everything the instance fields of an object lead to. Static fields are not followed.
     *
     * @param root the object the walk starts from, or null
     * @return what the walk found
     */
    static String render(Object root) {
        return new ObjectWalker(root, false).text();
    }

    /**
     * Gets what the walk wrote: the names of the classes and of the fields, every text and number, and the
     * bytes of every byte array as text, as hexadecimal digits, as decimal numbers and as Base64.
     *
     * @return the text
     */
    String text() {
        return text.toString();
    }

    /**
     * Gets the objects the walk reached.
     *
     * @return the objects, compared by identity
     */
    Set<Object> reached() {
        return Collections.unmodifiableSet(reached);
    }

    /**
     * Writes a value and goes on from it.
     *
     * @param value the value, or null
     */
    private void visit(Object value) {
        if (value == null) {
            text.append("null ");
        } else if (value instanceof CharSequence || value instanceof Number || value instanceof Boolean
            || value instanceof Character || value instanceof Enum) {
            text.append(value).append(' ');
        } else if (value instanceof Class) {
            text.append(((Class<?>) value).getName()).append(' ');
        } else if (reached.add(value)) {
            enter(value);
        }
    }

    /**
     * Writes what an object holds.
     *
     * @param value the object, which was not entered before
     */
    private void enter(Object value) {
        Class<?> type = value.getClass();

        text.append(type.getName()).append(" { ");

        if (value instanceof byte[]) {
            writeBytes((byte[]) value);
        } else if (value instanceof char[]) {
            text.append((char[]) value).append(' ');
        } else if (type.isArray()) {
            for (int index = 0; index < Array.getLength(value); index++) {
                visit(Array.get(value, index));
            }
        } else if (!isOfThePlatform(type)) {
            visitFields(value, type);
        } else if (value instanceof Optional) {
            visit(((Optional<?>) value).orElse(null));
        } else if (value instanceof Iterable) {
            for (Object element : (Iterable<?>) value) {
                visit(element);
            }
        } else if (value instanceof Map) {
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
                visit(entry.getKey());
                visit(entry.getValue());
            }
        } else if (value instanceof Map.Entry) {
            visit(((Map.Entry<?, ?>) value).getKey());
            visit(((Map.Entry<?, ?>) value).getValue());
        }

        text.append("} ");
    }

    /**
     * Tells whether a class belongs to the Java platform.
     *
     * @param type the class
     * @return true when the class was loaded by the boot or the platform class loader
     */
    private static boolean isOfThePlatform(Class<?> type) {
        ClassLoader loader = type.getClassLoader();

        return loader == null || loader == ClassLoader.getPlatformClassLoader();
    }

    /**
     * Reads the fields of an object, of its class and of every class it extends.
     *
     * @param value the object
     * @param type the class of the object
     */
    private void visitFields(Object value, Class<?> type) {
        Class<?> current = type;

        while (current != null && !isOfThePlatform(current)) {
            boolean firstVisit = classes.add(current);

            for (Field field : current.getDeclaredFields()) {
                boolean isStatic = Modifier.isStatic(field.getModifiers());

                if (isStatic && (!followsStaticFields || !firstVisit)) {
                    continue;
                }

                text.append(field.getName()).append(" = ");

                if (field.trySetAccessible()) {
                    visit(read(field, isStatic ? null : value));
                } else {
                    text.append("refused ");
                }
            }

            current = current.getSuperclass();
        }
    }

    /**
     * Reads a field that was made accessible.
     *
     * @param field the field
     * @param owner the object, or null for a static field
     * @return the value of the field
     */
    private static Object read(Field field, Object owner) {
        try {
            return field.get(owner);
        } catch (IllegalAccessException refused) {
            throw new IllegalStateException(refused);
        }
    }

    /**
     * Writes bytes in the forms a tool prints them in.
     *
     * @param bytes the bytes
     */
    private void writeBytes(byte[] bytes) {
        text.append(new String(bytes, StandardCharsets.UTF_8)).append(' ');
        text.append(Arrays.toString(bytes)).append(' ');
        text.append(Base64.getEncoder().encodeToString(bytes)).append(' ');

        for (byte value : bytes) {
            text.append(String.format("%02x", value & 0xff));
        }

        text.append(' ');
    }
}
