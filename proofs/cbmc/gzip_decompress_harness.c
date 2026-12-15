/**
 * \file gzip_decompress_harness.c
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

#include <twdiw/encoding/gzip.h>

#include <puff.h>

#include <assert.h>

/* CONSTANTS *****************************************************************/

#ifndef MAX_INPUT_LENGTH
#define MAX_INPUT_LENGTH 64U
#endif

#define OUTPUT_CAPACITY 8U

/* DECLARATIONS **************************************************************/

size_t        nondet_size(void);
int           nondet_int(void);
unsigned long nondet_unsigned_long(void);

/* DEFINITIONS ***************************************************************/

/**
 * \brief Stands in for the inflate implementation, which is not part of the proof.
 *
 * It behaves as any inflate that keeps to the contract of puff may: it reads no byte outside
 * the compressed stream it is given, writes no byte outside the output space it is given,
 * returns any result, and for a result that is zero or negative reports any number of bytes
 * written and consumed up to what it was given. The first and the last byte of both ranges
 * are touched, so that a range the caller got wrong fails the proof.
 */
int
puff(unsigned char* dest, unsigned long* destlen, const unsigned char* source, unsigned long* sourcelen)
{
  const int           result   = nondet_int();
  const unsigned long written  = nondet_unsigned_long();
  const unsigned long consumed = nondet_unsigned_long();

  __CPROVER_assume(written <= *destlen);
  __CPROVER_assume(consumed <= *sourcelen);

  assert(*sourcelen > 0UL);

  (void)source[0];
  (void)source[*sourcelen - 1UL];

  if (*destlen > 0UL)
  {
    dest[0]              = 0U;
    dest[*destlen - 1UL] = 0U;
  }

  if (result <= 0)
  {
    *destlen   = written;
    *sourcelen = consumed;
  }

  return result;
}

/**
 * \brief Proves the reader of the GZIP container is memory safe for every input of up to
 *        MAX_INPUT_LENGTH bytes and every output buffer size up to OUTPUT_CAPACITY.
 *
 * The input is left uninitialised, so the proof covers every header: all flags, optional
 * fields of every length that fits and fields that are cut short. The compressed stream is
 * not inflated here: the stand-in above gives every outcome an inflate can have. The proof
 * shows that the header parser hands the inflate a range that is not empty and lies inside
 * the input, before the trailer, that the trailer is read inside the input, and that the
 * checksum is computed over bytes inside the output buffer. On success the reader reports no
 * more bytes than the caller's buffer holds. On failure it reports zero.
 */
int
main(void)
{
  byte_t input[MAX_INPUT_LENGTH];
  byte_t output[OUTPUT_CAPACITY];

  const size_t input_length = nondet_size();
  const size_t output_size  = nondet_size();

  __CPROVER_assume(input_length <= MAX_INPUT_LENGTH);
  __CPROVER_assume(output_size <= OUTPUT_CAPACITY);

  size_t              output_length = nondet_size();
  const twdiw_error_t result        = twdiw_gzip_decompress(input, input_length, output, output_size, &output_length);

  if (result == TWDIW_SUCCESS)
  {
    assert(input_length > TWDIW_GZIP_MIN_SIZE);
    assert(output_length <= output_size);
  }
  else
  {
    assert(output_length == 0U);
  }

  return 0;
}
