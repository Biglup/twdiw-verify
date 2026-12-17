# \file test_redaction.py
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

"""Tests that a result writes nothing a credential discloses when it is printed, logged, copied or serialized."""

from __future__ import annotations

import base64
import collections
import copy
import dataclasses
import functools
import gc
import inspect
import io
import json
import logging
import pickle
import pprint
import reprlib
import traceback
import types
import unittest
import weakref
from typing import Any, Callable, NamedTuple

from twdiw_verify import CredentialResult, PresentationResult, StatusListResult
from twdiw_verify._types import _VAULT

from .testdata import Result, get_case, read_value, run_case

CLAIM_NAME = "memberId"
"""The name of a claim of the credential of the shared test data."""

SEPARATORS = ("", ",", ", ", " ", "-", ":")
"""The separators the bytes of a text are printed with, as hexadecimal digits and as decimal
numbers."""

HOLDINGS = 26
"""Number of ways hold holds a result."""

Rendering = Callable[[object], str]
"""A way of printing or serializing a value."""

NOT_STATE = (
    type,
    types.ModuleType,
    types.BuiltinFunctionType,
    types.CodeType,
    types.FrameType,
    types.TracebackType,
)
"""What a walk of the state of a value does not enter: classes, modules and the frames of a
traceback, which lead to the whole program and not to what the value holds."""


class Record(NamedTuple):
    """A value an application logs, with a result in one of its members."""

    number: int
    result: object


@dataclasses.dataclass(frozen=True)
class Context:
    """A value an application logs, with a result in one of its fields and a generated repr."""

    count: int
    result: object


class Plain:
    """A value an application logs, with a result in one of its attributes and no repr of its own."""

    def __init__(self, result: object) -> None:
        """Keeps the result.

        Args:
            result: The result.
        """
        self.count = 1
        self.result = result


class Slotted:
    """A value an application logs, with a result in a slot under a private name."""

    __slots__ = ("__result",)

    def __init__(self, result: object) -> None:
        """Keeps the result.

        Args:
            result: The result.
        """
        self.__result = result


def untyped(value: object) -> Any:
    """Hands a value to a function of the language as if it had the type the function asks for.

    Args:
        value: The value.

    Returns:
        The same value, with no type.
    """
    return value


def attempt(call: Callable[[], object]) -> object:
    """Makes a copy of a result, or gives the exception when the copy cannot be made.

    Args:
        call: Makes the copy.

    Returns:
        The copy or the exception.
    """
    try:
        return call()
    except Exception as error:
        return error


def written(render: Rendering, value: object) -> str:
    """Gives what a rendering writes, or what the exception says when it raises.

    A message that is logged discloses as much as a value that is.

    Args:
        render: The rendering.
        value: The value to render.

    Returns:
        What was written.
    """
    try:
        return render(value)
    except Exception as error:
        return f"{type(error).__name__}: {error} {error!r} {error.args!r}"


def hold(result: Result) -> list[tuple[str, object]]:
    """Gives every way a result is held.

    The ways are: on its own, in the containers of the language, in the attributes of objects with
    and without a repr of their own, in an exception, behind a function, and as the copies the
    language makes of it.

    Args:
        result: The result.

    Returns:
        The values that hold it, each with what it is.
    """
    failure = ValueError("The credential was refused.", result)
    failure.__cause__ = RuntimeError(result)

    return [
        ("a value", result),
        ("a list", [1, result]),
        ("a tuple", (result, "context")),
        ("the value of a dict", {"count": 1, "result": result}),
        ("the key of a dict", {result: 1}),
        ("a set", {result}),
        ("a frozen set in a list", [frozenset([result])]),
        ("a deque", collections.deque([result])),
        ("the value of an ordered dict", collections.OrderedDict(result=result)),
        ("the value of a default dict", collections.defaultdict(list, result=[result])),
        ("the value of a chain of dicts", collections.ChainMap({}, {"result": result})),
        ("the value of a read-only mapping", types.MappingProxyType({"result": result})),
        ("a member of a named tuple", Record(1, result)),
        ("a field of a dataclass", Context(1, result)),
        ("a field of a dataclass in a field of a dataclass", Context(1, Context(2, [result]))),
        ("an attribute of a namespace", types.SimpleNamespace(count=1, result=result)),
        ("an attribute of an object", Plain(result)),
        ("a slot of an object", Slotted(result)),
        ("the arguments and the cause of an exception", failure),
        ("an argument of a partial function", functools.partial(print, result, end=result)),
        ("a variable of a closure", lambda: result),
        ("a shallow copy", attempt(lambda: copy.copy(result))),
        ("a deep copy", attempt(lambda: copy.deepcopy([result]))),
        ("what vars gives", attempt(lambda: dict(vars(result)))),
        ("what dataclasses.asdict gives", attempt(lambda: dataclasses.asdict(untyped(result)))),
        ("what dataclasses.replace gives", attempt(lambda: dataclasses.replace(untyped(result)))),
    ]


def walk_attributes(value: object, seen: set[int], depth: int = 0) -> list[object]:
    """Reads every value that can be reached from a value without calling a method.

    It reads the items of the containers, the attributes dir lists, the properties among them
    included, the slots under their private names, the instance dictionary, and the variables a
    function closes over. It does not enter what NOT_STATE names.

    Args:
        value: The value to start from.
        seen: The identities of the values that were read already.
        depth: Number of levels above this one.

    Returns:
        Every text and every number that was reached.
    """
    if id(value) in seen or depth > 12 or isinstance(value, NOT_STATE):
        return []

    seen.add(id(value))

    if value is None or isinstance(value, (str, bytes, bytearray, int, float)):
        return [value]

    reached: list[object] = []

    if isinstance(value, collections.abc.Mapping):
        for key, item in value.items():
            reached += walk_attributes(key, seen, depth + 1) + walk_attributes(item, seen, depth + 1)
    elif isinstance(value, collections.abc.Iterable):
        for item in value:
            reached += walk_attributes(item, seen, depth + 1)

    for cell in getattr(value, "__closure__", None) or ():
        reached += walk_attributes(cell.cell_contents, seen, depth + 1)

    for name in dir(value):
        if name.startswith("__") and name not in ("__dict__", "__cause__", "__context__", "__wrapped__"):
            continue

        attribute = attempt(functools.partial(getattr, value, name))

        if not isinstance(attribute, (types.MethodType, types.BuiltinMethodType)):
            reached += [name, *walk_attributes(attribute, seen, depth + 1)]

    return reached


def walk_referents(value: object, seen: set[int]) -> list[object]:
    """Reads every object the garbage collector says a value refers to, at every level.

    That is what the value itself keeps alive: its attributes, its slots, its items and the
    variables of its closures. It does not enter the globals of functions and what NOT_STATE
    names, which every object of a program leads to.

    Args:
        value: The value to start from.
        seen: The identities of the objects that were read already.

    Returns:
        Every text and every number that was reached.
    """
    if id(value) in seen or isinstance(value, NOT_STATE):
        return []

    seen.add(id(value))

    if value is None or isinstance(value, (str, bytes, bytearray, int, float)):
        return [value]

    if isinstance(value, types.FunctionType):
        referents: list[object] = [*(value.__closure__ or ()), value.__defaults__, value.__kwdefaults__]
    else:
        referents = gc.get_referents(value)

    return [found for referent in referents for found in walk_referents(referent, seen)]


def log(value: object) -> str:
    """Logs a value the ways a service does and gives what the handler wrote.

    The value is logged as the message, as an argument of a message with each placeholder, as an
    extra attribute of the record, and with the traceback of an exception that carries it.

    Args:
        value: The value.

    Returns:
        What was logged.
    """
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    logger = logging.Logger("twdiw_verify.tests.redaction")

    handler.setFormatter(logging.Formatter("%(levelname)s %(message)s %(context)s"))
    logger.addHandler(handler)
    logger.info(value, extra={"context": value})
    logger.warning("verified %s %r %a", value, value, value, extra={"context": [value]})

    try:
        raise RuntimeError("refused", value)
    except RuntimeError:
        logger.exception("failed with %s", value, extra={"context": None})

    return stream.getvalue()


def trace(value: object) -> str:
    """Gives the traceback of an exception raised while a value is a local variable, with the local variables.

    That is what a crash reporter writes.

    Args:
        value: The value.

    Returns:
        The traceback.
    """
    held = value

    try:
        raise RuntimeError(held)
    except RuntimeError as error:
        return "".join(traceback.TracebackException.from_exception(error, capture_locals=True).format())


def pickled(value: object) -> str:
    """Pickles a value with every protocol and gives the bytes as text and as hexadecimal digits.

    Args:
        value: The value.

    Returns:
        The pickles, or what the exception says for a protocol that raises.
    """
    forms = []

    for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
        try:
            data = pickle.dumps(value, protocol)
        except Exception as error:
            forms.append(f"{type(error).__name__}: {error}")
        else:
            forms += [data.decode("latin-1"), data.decode("utf-8", "replace"), data.hex()]

    return "\n".join(forms)


def reduced(value: object) -> str:
    """Asks a value for what it gives to pickle and to copy, with every protocol.

    Args:
        value: The value.

    Returns:
        What the value gave, or what the exception says.
    """
    protocols = range(pickle.HIGHEST_PROTOCOL + 1)
    asked = [attempt(functools.partial(value.__reduce_ex__, protocol)) for protocol in protocols]
    state: Any = value

    return repr([*asked, attempt(value.__reduce__), attempt(lambda: state.__getstate__())])


def unlimited() -> reprlib.Repr:
    """Makes the printer of reprlib write values in full.

    Returns:
        A printer whose limits are beyond every value of the tests.
    """
    printer = reprlib.Repr()

    for limit in ("maxlevel", "maxtuple", "maxlist", "maxarray", "maxdict", "maxset", "maxfrozenset", "maxdeque"):
        setattr(printer, limit, 1000)

    printer.maxstring = printer.maxlong = printer.maxother = 1000000

    return printer


def compare(value: object) -> str:
    """Gives the message of a failed assertion of unittest that compares a value with another.

    Args:
        value: The value.

    Returns:
        The message, which shows both values.
    """
    case = unittest.TestCase()
    case.maxDiff = None
    messages = []

    for assertion in (case.assertEqual, case.assertIs, case.assertIsNone, case.assertFalse):
        try:
            assertion(value, *([[0]] if assertion in (case.assertEqual, case.assertIs) else []))
        except AssertionError as error:
            messages.append(str(error))

    return "\n".join(messages)


RENDERINGS: dict[str, Rendering] = {
    "repr": repr,
    "str": str,
    "ascii": ascii,
    "an f-string": lambda value: f"{value} {value!r} {value!s} {value!a} {value=}",
    "format": lambda value: format(value) + "{0} {0!r}".format(value) + str(attempt(lambda: format(value, ">400"))),
    "the % operator": lambda value: "%s %r %a" % (value, value, value),
    "print": lambda value: (lambda stream: (print(value, [value], file=stream), stream.getvalue())[1])(io.StringIO()),
    "pprint": lambda value: pprint.pformat(value) + pprint.pformat([value], width=20, depth=40, compact=True),
    "reprlib without its limits": lambda value: unlimited().repr(value) + unlimited().repr([value]),
    "logging": log,
    "a traceback with local variables": trace,
    "the message of a failed assertion": compare,
    "json.dumps with str for what it does not know": lambda value: json.dumps(value, default=str, skipkeys=True),
    "json.dumps with repr for what it does not know": lambda value: json.dumps([value], default=repr, skipkeys=True),
    "json.dumps with vars for what it does not know": lambda value: json.dumps(value, default=vars, skipkeys=True),
    "json.dumps with the instance dictionary": lambda value: json.dumps(
        value, default=lambda unknown: unknown.__dict__, skipkeys=True
    ),
    "vars": lambda value: repr(vars(value)),
    "dataclasses.asdict and astuple": lambda value: repr(
        [attempt(lambda: dataclasses.asdict(untyped(value))), attempt(lambda: dataclasses.astuple(untyped(value)))]
    ),
    "inspect.getmembers": lambda value: repr(
        [member for member in inspect.getmembers(value) if not member[0].startswith("__")]
    ),
    "a walk of every attribute": lambda value: repr(walk_attributes(value, set())),
    "a walk of what the garbage collector reaches": lambda value: repr(walk_referents(value, set())),
    "pickle with every protocol": pickled,
    "what the value gives to pickle and to copy": reduced,
    "repr of a shallow copy": lambda value: repr(copy.copy(value)) + repr(walk_attributes(copy.copy(value), set())),
    "repr of a deep copy": lambda value: repr(copy.deepcopy(value)) + repr(walk_referents(copy.deepcopy(value), set())),
}
"""The ways a value is printed, logged, copied or serialized."""


def compact(text: str) -> str:
    """Leaves the white space out of a text.

    Bytes printed one to a line or with a space after each comma are then searched as a list.

    Args:
        text: The text.

    Returns:
        The text without white space.
    """
    return "".join(text.split())


def base64_windows(data: bytes) -> list[str]:
    """Makes the Base64 digits bytes give wherever they are in a buffer.

    Args:
        data: The bytes.

    Returns:
        For each of the three positions the bytes can start at within a group of three, the
        digits that depend on these bytes alone, in both alphabets.
    """
    windows = []

    for offset in range(3):
        padded = bytes(offset) + data
        digits = base64.b64encode(padded).decode("ascii").rstrip("=")
        window = digits[(offset + 1 if offset else 0) : (None if len(padded) % 3 == 0 else -1)]

        windows += [window, window.replace("+", "-").replace("/", "_")]

    return windows


@functools.lru_cache(maxsize=None)
def forms(text: str) -> tuple[str, ...]:
    """Gives the forms a text can be written in.

    The forms are the text, the text as repr, ascii and json.dumps write it, its UTF-8 bytes as
    repr writes them, as one character for a byte, as hexadecimal digits and as decimal numbers
    with several separators, the numbers of its characters, and its bytes as Base64.

    Args:
        text: The text.

    Returns:
        The forms.
    """
    data = text.encode("utf-8")
    found = {
        text,
        repr(text)[1:-1],
        ascii(text)[1:-1],
        json.dumps(text)[1:-1],
        json.dumps(text, ensure_ascii=False)[1:-1],
        repr(data)[2:-1],
        repr(repr(data)[2:-1])[1:-1],
        json.dumps(repr(data)[2:-1])[1:-1],
        data.decode("latin-1"),
        *base64_windows(data),
    }

    for separator in SEPARATORS:
        digits = separator.join(f"{byte:02x}" for byte in data)
        found |= {digits, digits.upper()}

        if separator:
            found |= {separator.join(map(str, data)), separator.join(str(ord(character)) for character in text)}

    return tuple(found)


def find_in(sensitive: list[str], output: str, loosely: bool = True) -> str | None:
    """Finds the first sensitive text that is in what was written, in any of its forms.

    What was written is searched as it is. Unless the search is strict it is also searched
    without its white space, and without the quotation marks pprint puts between the pieces of a
    long text it writes on several lines.

    Args:
        sensitive: The texts that must not be written.
        output: What was written.
        loosely: Whether white space and the seams of pprint are ignored.

    Returns:
        The form that was found, or None when there is none.
    """
    searched = [output]

    if loosely:
        joined = compact(output)

        for seam in ("'b'", '"b"', "''", '""'):
            joined = joined.replace(seam, "")

        searched += [compact(output), joined]

    for text in sensitive:
        for form in forms(text):
            if form in output or (loosely and any(compact(form) in where for where in searched)):
                return form

    return None


def sensitive_of(credential: dict[str, Any]) -> list[str]:
    """Gives what a credential discloses.

    Args:
        credential: The credential, as the document of the library spells it.

    Returns:
        The issuer, the holder, the key of the holder, the identifier, the name of a claim and the
        value of every claim.
    """
    claims = credential["claims"]

    return [
        credential["issuer"],
        credential["subject"],
        credential["holder_public_key"],
        credential["id"],
        *(claim["name"] for claim in claims if claim["name"] == CLAIM_NAME),
        *(str(claim["value"]) for claim in claims),
    ]


def subjects() -> list[tuple[str, Result, list[str]]]:
    """Gives a valid result of each kind, with what it must not disclose.

    What a result must not disclose is read from the expected document of the shared test data,
    not from the result. A status list result discloses no claim, and what it must not write is
    its document. That document says nothing its attributes do not say, so it is searched for
    as the library wrote it, white space included: a serializer that writes the attributes
    writes the same members with other white space.

    Returns:
        For each kind its name, the result and the texts.
    """
    credential = read_value("expected/credential_valid.json")
    presentation = read_value("expected/presentation_valid.json")
    presented = json.loads(presentation)
    holder = [presented[name] for name in ("holder", "audience", "nonce", "id", "holder_public_key")]
    credentials = [text for credential in presented["credentials"] for text in sensitive_of(credential)]

    return [
        (
            "a credential result",
            run_case(get_case("credential_valid")),
            [credential, *sensitive_of(json.loads(credential))],
        ),
        ("a presentation result", run_case(get_case("presentation_valid")), [presentation, *holder, *credentials]),
        ("a status list result", run_case(get_case("status_list_set")), [read_value("expected/status_list_set.json")]),
    ]


class Search(unittest.TestCase):
    """The search the other tests of this file rely on."""

    def test_finds_what_a_credential_discloses_in_every_rendering(self) -> None:
        """Finds what a credential discloses in every rendering of a value that does not hide it."""
        document = read_value("expected/credential_valid.json")
        sensitive = [document, *sensitive_of(json.loads(document))]

        self.assertEqual(len(sensitive), 9)
        self.assertIn("王小明", sensitive)
        self.assertIn(CLAIM_NAME, sensitive)

        for how, render in RENDERINGS.items():
            for text in sensitive:
                open_values = (text, Plain(text), Context(1, text), [text.encode("utf-8")], Plain(text.encode("utf-8")))

                found = [find_in([text], written(render, value)) for value in open_values]

                self.assertTrue(any(form is not None for form in found), f"{how} for {text}")

    def test_finds_a_text_in_every_form_it_is_written_in(self) -> None:
        """Finds a text as bytes, as numbers, as hexadecimal digits, as Base64 and as pprint wraps it."""
        document = read_value("expected/credential_valid.json")

        for text in (document, *sensitive_of(json.loads(document))):
            data = text.encode("utf-8")
            encoded = (
                repr(data),
                repr(list(data)),
                repr(bytearray(data)),
                pprint.pformat(text, width=30),
                pprint.pformat(data, width=30),
                pprint.pformat(list(data), width=30),
                json.dumps([text]),
                json.dumps(repr(data)),
                data.hex(":").upper(),
                base64.b64encode(b"a" + data + b"b").decode("ascii"),
                base64.urlsafe_b64encode(b"ab" + data).decode("ascii"),
                repr([ord(character) for character in text]),
                pickle.dumps(text, 0).decode("latin-1"),
                pickle.dumps(data).decode("latin-1"),
            )

            for index, output in enumerate(encoded):
                self.assertIsNotNone(find_in([text], output), f"{text} in the encoding {index}: {output[:80]}")


class Redaction(unittest.TestCase):
    """A result that is printed, logged, copied or serialized."""

    def test_writes_nothing_a_credential_discloses_however_it_is_held(self) -> None:
        """Writes nothing a credential discloses, however it is held and however it is rendered."""
        leaks = []
        combinations = 0

        for kind, result, sensitive in subjects():
            holds = hold(result)

            self.assertEqual(len(holds), HOLDINGS)

            for held, value in holds:
                for how, render in RENDERINGS.items():
                    found = find_in(sensitive, written(render, value), not isinstance(result, StatusListResult))

                    if found is not None:
                        leaks.append(f"{how} for {kind} as {held} writes {found[:40]}")

                    combinations += 1

        self.assertEqual(combinations, 3 * HOLDINGS * len(RENDERINGS))
        self.assertEqual(leaks, [], f"{len(leaks)} of {combinations} combinations disclose something")

    def test_is_searched_by_a_check_that_finds_what_the_verified_data_and_the_document_disclose(self) -> None:
        """Is searched by a check that finds everything in the verified data and in the document a result hands out."""
        (_, credential, disclosed), (_, presentation, presented), _ = subjects()

        assert isinstance(credential, CredentialResult) and isinstance(presentation, PresentationResult)

        for result, data, sensitive in (
            (credential, credential.credential(), disclosed),
            (presentation, presentation.presentation(), presented),
        ):
            self.assertEqual(result.json_text(), sensitive[0])

            for text in sensitive[1:]:
                self.assertIsNotNone(find_in([text], repr(data)), text)
                self.assertIsNotNone(find_in([text], pprint.pformat(data, width=40)), text)
                self.assertIsNotNone(find_in([text], repr(dataclasses.asdict(untyped(data)))), text)
                self.assertIsNotNone(find_in([text], repr(result.json())), text)
                self.assertIsNotNone(find_in([text], result.json_text()), text)

    def test_is_printed_as_its_type_and_its_result_code(self) -> None:
        """Is printed as its type, its validity, the name of its result code and its result code."""
        valid = run_case(get_case("credential_valid"))
        refused = run_case(get_case("credential_expired"))
        presentation = run_case(get_case("presentation_valid"))
        status = run_case(get_case("status_list_set"))

        self.assertEqual(repr(valid), "CredentialResult(valid=True, error_name='TWDIW_SUCCESS', error_code=0)")
        self.assertEqual(repr(refused), "CredentialResult(valid=False, error_name='TWDIW_ERROR_EXPIRED', error_code=10)")
        self.assertEqual(repr(presentation), "PresentationResult(valid=True, error_name='TWDIW_SUCCESS', error_code=0)")
        self.assertEqual(repr(status), "StatusListResult(valid=True, error_name='TWDIW_SUCCESS', error_code=0)")

        for result in (valid, refused, presentation, status):
            self.assertEqual(str(result), repr(result))
            self.assertEqual(f"{result}", repr(result))
            self.assertEqual(f"{result:>90}", repr(result).rjust(90))
            self.assertEqual("%s" % (result,), repr(result))
            self.assertEqual(pprint.pformat(result), repr(result))
            self.assertEqual(json.dumps({"result": result}, default=str), json.dumps({"result": repr(result)}))
            self.assertEqual(repr(Context(1, result)), f"Context(count=1, result={result!r})")

    def test_has_the_validity_and_the_result_code_as_its_only_attributes(self) -> None:
        """Has the validity and the result code as its only attributes, and methods for everything else."""
        members = {"valid", "error_name", "error_code", "message"}

        for _, result, _ in subjects():
            own = members | {"set"} if isinstance(result, StatusListResult) else members
            methods = {"json", "json_text", "credential", "presentation"} & set(dir(result))

            self.assertEqual(set(vars(result)), own)
            self.assertEqual({name for name in dir(result) if not name.startswith("_")} - methods, own)
            self.assertFalse(dataclasses.is_dataclass(result))
            self.assertFalse(hasattr(result, "__slots__"))

            for name in methods:
                self.assertTrue(inspect.ismethod(getattr(result, name)), name)
                self.assertFalse(isinstance(inspect.getattr_static(result, name), property), name)

            for value in vars(result).values():
                self.assertIsInstance(value, (bool, int, str))

            self.assertEqual(
                json.loads(json.dumps(result, default=vars)),
                {name: getattr(result, name) for name in sorted(own, key=list(vars(result)).index)},
            )

    def test_is_its_own_copy_and_cannot_be_pickled(self) -> None:
        """Gives itself as its copy, and refuses to be pickled, because a pickle would carry the document."""
        for kind, result, _ in subjects():
            self.assertIs(copy.copy(result), result, kind)
            self.assertIs(copy.deepcopy(result), result, kind)
            self.assertIs(copy.deepcopy([result])[0], result, kind)
            self.assertIs(copy.deepcopy(Context(1, result)).result, result, kind)

            for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
                with self.assertRaisesRegex(TypeError, "cannot be pickled"):
                    pickle.dumps(result, protocol)

                with self.assertRaisesRegex(TypeError, "cannot be pickled"):
                    pickle.dumps({"results": [result]}, protocol)

                with self.assertRaisesRegex(TypeError, "cannot be pickled"):
                    result.__reduce_ex__(protocol)

            with self.assertRaisesRegex(TypeError, "cannot be pickled"):
                result.__reduce__()

            with self.assertRaises(TypeError):
                dataclasses.replace(untyped(result))

            with self.assertRaises(TypeError):
                dataclasses.asdict(untyped(result))

            with self.assertRaises(TypeError):
                dataclasses.astuple(untyped(result))

            with self.assertRaises(TypeError):
                dataclasses.fields(untyped(result))

    def test_is_equal_to_itself_only_and_keeps_its_document_while_it_lives(self) -> None:
        """Is equal to itself only, can be the key of a dict, and lets go of its document when it is collected."""
        first = run_case(get_case("credential_valid"))
        second = run_case(get_case("credential_valid"))

        self.assertEqual(first, first)
        self.assertNotEqual(first, second)
        self.assertEqual(first.json(), second.json())
        self.assertEqual({first: 1, second: 2}[first], 1)
        self.assertEqual(len({first, second, first}), 2)

        assert isinstance(first, CredentialResult) and isinstance(second, CredentialResult)

        self.assertIs(first.credential(), first.credential())
        self.assertEqual(first.credential(), second.credential())
        self.assertIs(first.json(), first.json())

        entries = len(_VAULT)
        document = weakref.ref(second.credential())

        del second
        gc.collect()

        self.assertEqual(len(_VAULT), entries - 1)
        self.assertIsNone(document())
        self.assertEqual(first.json_text(), read_value("expected/credential_valid.json"))
