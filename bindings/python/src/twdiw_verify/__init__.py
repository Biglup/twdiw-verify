# \file __init__.py
#
# \author angel.castillo
#
# Copyright 2026 Biglup Labs
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Offline verifier for Taiwan Digital Identity Wallet credentials, presentations and status lists.

The package is the Python binding of twdiw-verify, a C library, which it carries compiled in.
A credential that is accepted from C is accepted here, and one that is refused is refused
with the same result code. Nothing is downloaded, and a check that fails is a result, never
an exception.
"""

from ._api import (
    DEFAULT_MAX_INPUT_LENGTH,
    LARGEST_MAX_INPUT_LENGTH,
    check_status_list,
    get_version,
    verify_credential,
    verify_presentation,
)
from ._types import (
    Claim,
    Credential,
    CredentialResult,
    InputText,
    JsonValue,
    Outcome,
    Presentation,
    PresentationResult,
    StatusEntry,
    StatusListResult,
)

__all__ = [
    "DEFAULT_MAX_INPUT_LENGTH",
    "LARGEST_MAX_INPUT_LENGTH",
    "Claim",
    "Credential",
    "CredentialResult",
    "InputText",
    "JsonValue",
    "Outcome",
    "Presentation",
    "PresentationResult",
    "StatusEntry",
    "StatusListResult",
    "check_status_list",
    "get_version",
    "verify_credential",
    "verify_presentation",
]
