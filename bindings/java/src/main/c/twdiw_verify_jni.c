/**
 * \file twdiw_verify_jni.c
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

/* INCLUDES ******************************************************************/

#include "io_biglup_twdiw_verify_NativeLibrary.h"

#include <twdiw/simple/simple.h>

#include <jni.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief The class of the error that tells Java a buffer could not be allocated.
 */
#define OUT_OF_MEMORY_ERROR "java/lang/OutOfMemoryError"

/**
 * \brief The class of the exception that tells Java an argument that must be given is null.
 */
#define NULL_POINTER_EXCEPTION "java/lang/NullPointerException"

/**
 * \brief The message of the error for a buffer that could not be allocated.
 */
#define NO_MEMORY_MESSAGE "There is no memory for the buffers of the call, of the sizes the library asks for."

/**
 * \brief The message of the exception for a call without the array that receives the result code.
 */
#define NO_CODE_MESSAGE "code must not be null."

/**
 * \brief The longest document that fits in a Java array, whose length is a signed 32 bit number.
 */
#define MAX_DOCUMENT_LENGTH 2147483647U

/* TYPES *********************************************************************/

/**
 * \brief A text of a call, copied out of its Java array.
 */
typedef struct
{
    /**
     * \brief The bytes of the text, or \c NULL when the call gives no such text. A text with no
     *        bytes still has an address, because the library tells an empty text from none.
     */
    char* data;

    /**
     * \brief Number of bytes of the text.
     */
    size_t length;
} text_t;

/**
 * \brief The two buffers of a call, of the sizes the library asks for.
 */
typedef struct
{
    /**
     * \brief The work buffer.
     */
    byte_t* work;

    /**
     * \brief Size of the work buffer in bytes.
     */
    size_t work_size;

    /**
     * \brief The buffer that receives the document.
     */
    char* json;

    /**
     * \brief Size of the buffer of the document in bytes.
     */
    size_t json_size;

    /**
     * \brief Length of the document the library wrote, without its null terminator.
     */
    size_t json_length;
} buffers_t;

/* STATIC FUNCTIONS **********************************************************/

/**
 * \brief Tells whether a Java exception is waiting to be thrown.
 *
 * While one is waiting, only the few functions of the Java native interface that release
 * something may be called, so every step of a call asks first.
 *
 * \param[in] env The interface of the calling thread.
 *
 * \return \c true when an exception is pending.
 */
static bool
is_exception_pending(JNIEnv* env)
{
  return (*env)->ExceptionCheck(env) != JNI_FALSE;
}

/**
 * \brief Makes Java throw an exception once the native function returns.
 *
 * Nothing is thrown while another exception is pending: that one is kept. When the class
 * cannot be found, the lookup has left an exception of its own pending, which is the one Java
 * then gets.
 *
 * \param[in] env The interface of the calling thread.
 * \param[in] class_name The name of the class of the exception, with slashes.
 * \param[in] message The message of the exception. It holds nothing from the input.
 */
static void
throw_new(JNIEnv* env, const char* class_name, const char* message)
{
  if (!is_exception_pending(env))
  {
    const jclass exception_class = (*env)->FindClass(env, class_name);

    if (exception_class != NULL)
    {
      (void)(*env)->ThrowNew(env, exception_class, message);
      (*env)->DeleteLocalRef(env, exception_class);
    }
  }
}

/**
 * \brief Copies a text out of its Java array into memory of its own.
 *
 * The copy is taken with one region read, so no critical section is held and the array can be
 * changed by another thread afterwards without the library seeing it. An array that is
 * \c NULL gives a text that is \c NULL, which the library takes for a text that is not given.
 *
 * \param[in] env The interface of the calling thread.
 * \param[in] array The Java array, or \c NULL.
 * \param[out] text Receives the copy. It must be released with \ref release_text on every
 *             path, also when the function fails.
 *
 * \return \c true when the text was copied. Otherwise a Java exception is pending: an
 *         \c OutOfMemoryError when there is no memory for the copy.
 */
static bool
read_text(JNIEnv* env, const jbyteArray array, text_t* text)
{
  bool is_read = !is_exception_pending(env);

  text->data   = NULL;
  text->length = 0U;

  if (is_read && (array != NULL))
  {
    const jsize  array_length = (*env)->GetArrayLength(env, array);
    const size_t length       = (array_length > 0) ? (size_t)array_length : 0U;

    text->data = (char*)malloc((length > 0U) ? length : 1U);

    if (text->data == NULL)
    {
      throw_new(env, OUT_OF_MEMORY_ERROR, NO_MEMORY_MESSAGE);
      is_read = false;
    }
    else
    {
      (*env)->GetByteArrayRegion(env, array, 0, array_length, (jbyte*)text->data);

      text->length = length;
      is_read      = !is_exception_pending(env);
    }
  }

  return is_read;
}

/**
 * \brief Releases the copy of a text.
 *
 * \param[in,out] text The text. It may hold no copy.
 */
static void
release_text(text_t* text)
{
  free(text->data);

  text->data   = NULL;
  text->length = 0U;
}

/**
 * \brief Allocates the two buffers of a call.
 *
 * The buffers are not cleared: the library does not need them initialized. A size the library
 * gives as \c SIZE_MAX cannot be represented, so no buffer has it and it is reported as no
 * memory.
 *
 * \param[in] env The interface of the calling thread.
 * \param[in] work_size Size of the work buffer, from the \c get_work_size function of the call.
 * \param[in] json_size Size of the buffer of the document, from its \c get_json_size function.
 * \param[out] buffers Receives the buffers. They must be released with \ref release_buffers on
 *             every path, also when the function fails.
 *
 * \return \c true when both buffers were allocated. Otherwise a Java exception is pending: an
 *         \c OutOfMemoryError when there is no memory for them.
 */
static bool
allocate_buffers(JNIEnv* env, const size_t work_size, const size_t json_size, buffers_t* buffers)
{
  bool is_allocated = false;

  buffers->work        = NULL;
  buffers->work_size   = work_size;
  buffers->json        = NULL;
  buffers->json_size   = json_size;
  buffers->json_length = 0U;

  if (!is_exception_pending(env))
  {
    if ((work_size != SIZE_MAX) && (json_size != SIZE_MAX))
    {
      buffers->work = (byte_t*)malloc((work_size > 0U) ? work_size : 1U);
      buffers->json = (char*)malloc((json_size > 0U) ? json_size : 1U);
    }

    is_allocated = (buffers->work != NULL) && (buffers->json != NULL);

    if (!is_allocated)
    {
      throw_new(env, OUT_OF_MEMORY_ERROR, NO_MEMORY_MESSAGE);
    }
  }

  return is_allocated;
}

/**
 * \brief Releases the two buffers of a call.
 *
 * \param[in,out] buffers The buffers. Either may not have been allocated.
 */
static void
release_buffers(buffers_t* buffers)
{
  free(buffers->work);
  free(buffers->json);

  buffers->work = NULL;
  buffers->json = NULL;
}

/**
 * \brief Hands the answer of the library to Java: the result code and the document.
 *
 * The result code is stored in the first element of \p code, and the document is copied into
 * a new Java array, exactly as the library wrote it and without its null terminator.
 *
 * A call that wrote no document, or that gives a length beyond its buffer or beyond what a
 * Java array holds, did what the library never does. Nothing is read from the buffer then, and
 * Java gets no document next to the result code.
 *
 * \param[in] env The interface of the calling thread.
 * \param[in] result The result code the library returned.
 * \param[in] buffers The buffers of the call, with the length of the document.
 * \param[out] code The Java array whose first element receives the result code.
 *
 * \return The document, or \c NULL. With \c NULL either a Java exception is pending, a
 *         \c NullPointerException when \p code is \c NULL or the error of an array that could
 *         not be made, or none is and the library wrote no document.
 */
static jbyteArray
write_result(JNIEnv* env, const int32_t result, const buffers_t* buffers, const jintArray code)
{
  jbyteArray document = NULL;
  const jint value    = (jint)result;

  if (code == NULL)
  {
    throw_new(env, NULL_POINTER_EXCEPTION, NO_CODE_MESSAGE);
  }
  else
  {
    (*env)->SetIntArrayRegion(env, code, 0, 1, &value);
  }

  if (!is_exception_pending(env) && (buffers->json_length > 0U) && (buffers->json_length < buffers->json_size) && (buffers->json_length <= MAX_DOCUMENT_LENGTH))
  {
    const jsize length = (jsize)buffers->json_length;

    document = (*env)->NewByteArray(env, length);

    if (document != NULL)
    {
      (*env)->SetByteArrayRegion(env, document, 0, length, (const jbyte*)buffers->json);

      if (is_exception_pending(env))
      {
        (*env)->DeleteLocalRef(env, document);

        document = NULL;
      }
    }
  }

  return document;
}

/* DEFINITIONS ***************************************************************/

/**
 * \brief Tells the Java virtual machine which version of the native interface this library
 *        needs, when the library is loaded.
 *
 * \param[in] vm The virtual machine. It is not used.
 * \param[in] reserved Not used.
 *
 * \return The version of the native interface: 1.6, which every Java 11 runtime and Android
 *         provide.
 */
JNIEXPORT jint JNICALL
JNI_OnLoad(JavaVM* vm, void* reserved)
{
  (void)vm;
  (void)reserved;

  return JNI_VERSION_1_6;
}

/**
 * \brief Prepares the library for a program with more than one thread.
 *
 * It calls \ref twdiw_simple_initialize. Java calls it once, from the initializer of the class
 * that loads this library, which the virtual machine runs in one thread while every other
 * thread that needs the class waits.
 *
 * \param[in] env The interface of the calling thread. It is not used.
 * \param[in] caller The class of the native method. It is not used.
 *
 * \return The result code of \ref twdiw_simple_initialize.
 */
JNIEXPORT jint JNICALL
Java_io_biglup_twdiw_verify_NativeLibrary_initialize(JNIEnv* env, jclass caller)
{
  (void)env;
  (void)caller;

  return (jint)twdiw_simple_initialize();
}

/**
 * \brief Gets the version of the library.
 *
 * \param[in] env The interface of the calling thread.
 * \param[in] caller The class of the native method. It is not used.
 *
 * \return The text of \ref twdiw_simple_get_version as a Java string, or \c NULL with an
 *         \c OutOfMemoryError pending when the string cannot be made.
 */
JNIEXPORT jstring JNICALL
Java_io_biglup_twdiw_verify_NativeLibrary_version(JNIEnv* env, jclass caller)
{
  (void)caller;

  return (*env)->NewStringUTF(env, twdiw_simple_get_version());
}

/**
 * \brief Verifies a credential with \ref twdiw_simple_credential_verify.
 *
 * The credential is copied out of its array, the two buffers are allocated with the sizes the
 * library asks for, and all three are released before the function returns, on every path.
 *
 * \param[in] env The interface of the calling thread.
 * \param[in] caller The class of the native method. It is not used.
 * \param[in] text The credential, as UTF-8 bytes.
 * \param[in] now The current time in seconds since the Unix epoch. It reaches the library as the
 *            64 bit number it is.
 * \param[in] clock_skew The clock skew in seconds, as the 32 bits of an unsigned number.
 * \param[out] code An array of one element that receives the result code of the library.
 *
 * \return The document the library wrote, or \c NULL, see \ref write_result. With \c NULL and
 *         an exception pending nothing was verified: an \c OutOfMemoryError when a buffer
 *         could not be allocated.
 */
JNIEXPORT jbyteArray JNICALL
Java_io_biglup_twdiw_verify_NativeLibrary_credentialVerify(
  JNIEnv*    env,
  jclass     caller,
  jbyteArray text,
  jlong      now,
  jint       clock_skew,
  jintArray  code)
{
  jbyteArray document = NULL;
  text_t     credential;
  buffers_t  buffers;

  (void)caller;

  const bool is_read      = read_text(env, text, &credential);
  const bool is_allocated = allocate_buffers(
    env,
    twdiw_simple_credential_get_work_size(credential.length),
    twdiw_simple_credential_get_json_size(credential.length),
    &buffers);

  if (is_read && is_allocated)
  {
    const int32_t result = twdiw_simple_credential_verify(
      credential.data,
      credential.length,
      (int64_t)now,
      (uint32_t)clock_skew,
      buffers.work,
      buffers.work_size,
      buffers.json,
      buffers.json_size,
      &buffers.json_length);

    document = write_result(env, result, &buffers, code);
  }

  release_buffers(&buffers);
  release_text(&credential);

  return document;
}

/**
 * \brief Verifies a presentation with \ref twdiw_simple_presentation_verify.
 *
 * The texts are copied out of their arrays, the two buffers are allocated with the sizes the
 * library asks for, and all of them are released before the function returns, on every path.
 *
 * \param[in] env The interface of the calling thread.
 * \param[in] caller The class of the native method. It is not used.
 * \param[in] text The presentation, as UTF-8 bytes.
 * \param[in] audience The expected audience, as UTF-8 bytes, or \c NULL when it is not given.
 * \param[in] nonce The expected nonce, as UTF-8 bytes, or \c NULL when it is not given.
 * \param[in] flags The flags of the library that skip a check, added together.
 * \param[in] now The current time in seconds since the Unix epoch. It reaches the library as the
 *            64 bit number it is.
 * \param[in] clock_skew The clock skew in seconds, as the 32 bits of an unsigned number.
 * \param[out] code An array of one element that receives the result code of the library.
 *
 * \return The document the library wrote, or \c NULL, see \ref write_result. With \c NULL and
 *         an exception pending nothing was verified: an \c OutOfMemoryError when a buffer
 *         could not be allocated.
 */
JNIEXPORT jbyteArray JNICALL
Java_io_biglup_twdiw_verify_NativeLibrary_presentationVerify(
  JNIEnv*    env,
  jclass     caller,
  jbyteArray text,
  jbyteArray audience,
  jbyteArray nonce,
  jint       flags,
  jlong      now,
  jint       clock_skew,
  jintArray  code)
{
  jbyteArray document = NULL;
  text_t     presentation;
  text_t     expected_audience;
  text_t     expected_nonce;
  buffers_t  buffers;

  (void)caller;

  const bool is_text_read     = read_text(env, text, &presentation);
  const bool is_audience_read = read_text(env, audience, &expected_audience);
  const bool is_nonce_read    = read_text(env, nonce, &expected_nonce);
  const bool is_allocated     = allocate_buffers(
    env,
    twdiw_simple_presentation_get_work_size(presentation.length),
    twdiw_simple_presentation_get_json_size(presentation.length),
    &buffers);

  if (is_text_read && is_audience_read && is_nonce_read && is_allocated)
  {
    const int32_t result = twdiw_simple_presentation_verify(
      presentation.data,
      presentation.length,
      expected_audience.data,
      expected_audience.length,
      expected_nonce.data,
      expected_nonce.length,
      (uint32_t)flags,
      (int64_t)now,
      (uint32_t)clock_skew,
      buffers.work,
      buffers.work_size,
      buffers.json,
      buffers.json_size,
      &buffers.json_length);

    document = write_result(env, result, &buffers, code);
  }

  release_buffers(&buffers);
  release_text(&expected_nonce);
  release_text(&expected_audience);
  release_text(&presentation);

  return document;
}

/**
 * \brief Checks a status entry against a status list with \ref twdiw_simple_status_list_check.
 *
 * The texts are copied out of their arrays, the two buffers are allocated with the sizes the
 * library asks for, and all of them are released before the function returns, on every path.
 *
 * \param[in] env The interface of the calling thread.
 * \param[in] caller The class of the native method. It is not used.
 * \param[in] list The status list as it was downloaded, as UTF-8 bytes.
 * \param[in] key The JSON text of one key or of a key set, as UTF-8 bytes.
 * \param[in] key_id The key id of the key in a key set, as UTF-8 bytes, or \c NULL to take the
 *            key id the status list names.
 * \param[in] status_list The address of the list, from the status entry, as UTF-8 bytes.
 * \param[in] status_index The index of the status entry, as UTF-8 bytes.
 * \param[in] status_purpose The purpose of the status entry, as UTF-8 bytes.
 * \param[in] now The current time in seconds since the Unix epoch. It reaches the library as the
 *            64 bit number it is.
 * \param[in] clock_skew The clock skew in seconds, as the 32 bits of an unsigned number.
 * \param[out] code An array of one element that receives the result code of the library.
 *
 * \return The document the library wrote, or \c NULL, see \ref write_result. With \c NULL and
 *         an exception pending nothing was checked: an \c OutOfMemoryError when a buffer
 *         could not be allocated.
 */
JNIEXPORT jbyteArray JNICALL
Java_io_biglup_twdiw_verify_NativeLibrary_statusListCheck(
  JNIEnv*    env,
  jclass     caller,
  jbyteArray list,
  jbyteArray key,
  jbyteArray key_id,
  jbyteArray status_list,
  jbyteArray status_index,
  jbyteArray status_purpose,
  jlong      now,
  jint       clock_skew,
  jintArray  code)
{
  jbyteArray document = NULL;
  text_t     downloaded_list;
  text_t     trusted_key;
  text_t     chosen_key_id;
  text_t     entry_list;
  text_t     entry_index;
  text_t     entry_purpose;
  buffers_t  buffers;

  (void)caller;

  const bool is_list_read    = read_text(env, list, &downloaded_list);
  const bool is_key_read     = read_text(env, key, &trusted_key);
  const bool is_key_id_read  = read_text(env, key_id, &chosen_key_id);
  const bool is_address_read = read_text(env, status_list, &entry_list);
  const bool is_index_read   = read_text(env, status_index, &entry_index);
  const bool is_purpose_read = read_text(env, status_purpose, &entry_purpose);
  const bool is_allocated    = allocate_buffers(
    env,
    twdiw_simple_status_list_get_work_size(downloaded_list.length, trusted_key.length),
    twdiw_simple_status_list_get_json_size(),
    &buffers);

  if (is_list_read && is_key_read && is_key_id_read && is_address_read && is_index_read && is_purpose_read && is_allocated)
  {
    const int32_t result = twdiw_simple_status_list_check(
      downloaded_list.data,
      downloaded_list.length,
      trusted_key.data,
      trusted_key.length,
      chosen_key_id.data,
      chosen_key_id.length,
      entry_list.data,
      entry_list.length,
      entry_index.data,
      entry_index.length,
      entry_purpose.data,
      entry_purpose.length,
      (int64_t)now,
      (uint32_t)clock_skew,
      buffers.work,
      buffers.work_size,
      buffers.json,
      buffers.json_size,
      &buffers.json_length);

    document = write_result(env, result, &buffers, code);
  }

  release_buffers(&buffers);
  release_text(&entry_purpose);
  release_text(&entry_index);
  release_text(&entry_list);
  release_text(&chosen_key_id);
  release_text(&trusted_key);
  release_text(&downloaded_list);

  return document;
}
