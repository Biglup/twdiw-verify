/**
 * \file twdiw.h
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_TWDIW_H
#define BIGLUP_LABS_INCLUDE_TWDIW_TWDIW_H

/* INCLUDES ******************************************************************/

#include <twdiw/crypto/es256.h>
#include <twdiw/crypto/sha256.h>
#include <twdiw/did/did_key.h>
#include <twdiw/encoding/base58.h>
#include <twdiw/encoding/base64.h>
#include <twdiw/encoding/base64url.h>
#include <twdiw/encoding/gzip.h>
#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/jose/jwk.h>
#include <twdiw/jose/jws.h>
#include <twdiw/jose/jws_view.h>
#include <twdiw/json/json.h>
#include <twdiw/json/json_document.h>
#include <twdiw/json/json_token.h>
#include <twdiw/json/json_type.h>
#include <twdiw/sdjwt/sd_jwt.h>
#include <twdiw/sdjwt/sd_jwt_claim.h>
#include <twdiw/sdjwt/sd_jwt_disclosure.h>
#include <twdiw/sdjwt/sd_jwt_view.h>
#include <twdiw/simple/simple.h>
#include <twdiw/status/status_list.h>
#include <twdiw/status/status_list_options.h>
#include <twdiw/status/status_list_workspace.h>
#include <twdiw/typedefs.h>
#include <twdiw/verify.h>
#include <twdiw/verify/credential.h>
#include <twdiw/verify/credential_options.h>
#include <twdiw/verify/credential_status.h>
#include <twdiw/verify/presentation.h>
#include <twdiw/verify/presentation_options.h>
#include <twdiw/verify/slice.h>
#include <twdiw/verify/verify_workspace.h>
#include <twdiw/version.h>

#endif // BIGLUP_LABS_INCLUDE_TWDIW_TWDIW_H
