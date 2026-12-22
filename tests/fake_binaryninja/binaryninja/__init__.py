"""Minimal stand-in for the Binary Ninja Python API, used only by the tests.

Only the names PE Triage touches (plus the enums the test contract asks for)
exist here.  Their names, signatures and enum values mirror the Binary Ninja
6.0 Python API (published by Vector 35 Inc. under the MIT License) so that the
plugin can be tested without it; the code is a minimal stand-in written for
these tests.  ``tests/test_api_conformance.py`` checks the interface against a
local installation when one is available.  State that tests inspect (registered
commands, log lines, message boxes, reports) is recorded on module-level
lists and classes; call :func:`_reset` between tests.
"""

from __future__ import annotations

import contextlib
import copy
import enum
import json
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

__version__ = "6.0.0-fake"

# ---------------------------------------------------------------------------
# logging
# ---------------------------------------------------------------------------

LOG: List[Tuple[str, str, str]] = []


def _log(level: str, text: Any, logger: str = "") -> None:
    LOG.append((level, str(text), logger))


def log_debug(text: Any, logger: str = "") -> None:
    _log("debug", text, logger)


def log_info(text: Any, logger: str = "") -> None:
    _log("info", text, logger)


def log_warn(text: Any, logger: str = "") -> None:
    _log("warn", text, logger)


def log_error(text: Any, logger: str = "") -> None:
    _log("error", text, logger)


# ---------------------------------------------------------------------------
# enums (values copied from binaryninja/enums.py)
# ---------------------------------------------------------------------------


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class SymbolBinding(enum.IntEnum):
    NoBinding = 0
    LocalBinding = 1
    GlobalBinding = 2
    WeakBinding = 3


class HighlightStandardColor(enum.IntEnum):
    NoHighlightColor = 0
    BlueHighlightColor = 1
    GreenHighlightColor = 2
    CyanHighlightColor = 3
    RedHighlightColor = 4
    MagentaHighlightColor = 5
    YellowHighlightColor = 6
    OrangeHighlightColor = 7
    WhiteHighlightColor = 8
    BlackHighlightColor = 9


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class SectionSemantics(enum.IntEnum):
    DefaultSectionSemantics = 0
    ReadOnlyCodeSectionSemantics = 1
    ReadOnlyDataSectionSemantics = 2
    ReadWriteDataSectionSemantics = 3
    ExternalSectionSemantics = 4


class SegmentFlag(enum.IntFlag):
    SegmentExecutable = 1
    SegmentWritable = 2
    SegmentReadable = 4
    SegmentContainsData = 8
    SegmentContainsCode = 16
    SegmentDenyWrite = 32
    SegmentDenyExecute = 64


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


class MetadataStoreFlag(enum.IntFlag):
    MetadataStoreEphemeral = 0
    MetadataStorePersistent = 1
    MetadataStoreMarksAnalysisChanged = 2


# ---------------------------------------------------------------------------
# environment
# ---------------------------------------------------------------------------

UI_ENABLED = False
USER_DIRECTORY: Optional[str] = None


def core_ui_enabled() -> bool:
    return UI_ENABLED


def user_directory() -> Optional[str]:
    return USER_DIRECTORY


# ---------------------------------------------------------------------------
# settings
# ---------------------------------------------------------------------------

_SETTING_TYPES = {"array": list, "boolean": bool, "number": (int, float), "string": str, "object": dict}
_ALLOWED_PROPERTIES = {
    "title", "type", "sorted", "isSerialized", "enum", "enumDescriptions", "minValue", "maxValue",
    "precision", "default", "aliases", "description", "ignore", "message", "readOnly", "optional",
    "hidden", "requiresRestart", "uiSelectionAction", "quickSettingsGroup",
}
_SCOPES = {"SettingsDefaultScope", "SettingsUserScope", "SettingsProjectScope", "SettingsResourceScope"}


class Settings:
    """Dictionary-backed settings that validate registrations like the core schema."""

    groups: Dict[str, str] = {}
    schema: Dict[str, Dict[str, Any]] = {}
    values: Dict[str, Any] = {}
    rejected: List[Tuple[str, str]] = []
    fail_reads: bool = False

    def __init__(self, instance_id: Optional[str] = None, handle: Any = None) -> None:
        self._instance_id = instance_id or "default"

    @property
    def instance_id(self) -> str:
        return self._instance_id

    def register_group(self, group: str, title: str) -> bool:
        Settings.groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        try:
            props = json.loads(properties)
        except ValueError:
            Settings.rejected.append((key, "invalid JSON"))
            return False
        problem = self._validate(key, props)
        if problem:
            Settings.rejected.append((key, problem))
            return False
        Settings.schema[key] = props
        return True

    @staticmethod
    def _validate(key: str, props: Any) -> Optional[str]:
        if not isinstance(props, dict):
            return "properties must be an object"
        group = key.split(".", 1)[0]
        if "." not in key or group not in Settings.groups:
            return "unknown group"
        for required in ("title", "type", "description"):
            if not isinstance(props.get(required), str):
                return f"missing {required}"
        if props["type"] not in _SETTING_TYPES:
            return "bad type"
        unknown = set(props) - _ALLOWED_PROPERTIES
        if unknown:
            return f"unknown properties {sorted(unknown)}"
        if "default" in props and props["default"] is not None:
            expected = _SETTING_TYPES[props["type"]]
            default = props["default"]
            if isinstance(default, bool) and props["type"] != "boolean":
                return "default has the wrong type"
            if not isinstance(default, expected):
                return "default has the wrong type"
            if props["type"] == "number":
                low, high = props.get("minValue"), props.get("maxValue")
                if (low is not None and default < low) or (high is not None and default > high):
                    return "default outside minValue/maxValue"
        for scope in props.get("ignore", []):
            if scope not in _SCOPES:
                return f"bad ignore scope {scope}"
        if props.get("hidden") and "ignore" not in props:
            return "hidden requires ignore"
        return None

    def contains(self, key: str) -> bool:
        return key in Settings.schema

    def _get(self, key: str) -> Any:
        if Settings.fail_reads:
            raise RuntimeError("settings backend failure")
        if key in Settings.values:
            return Settings.values[key]
        if key in Settings.schema:
            return Settings.schema[key].get("default")
        return None

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key) or False)

    def get_double(self, key: str, resource: Any = None) -> float:
        return float(self._get(key) or 0.0)

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key) or 0)

    def get_string(self, key: str, resource: Any = None) -> str:
        value = self._get(key)
        return "" if value is None else str(value)

    def _set(self, key: str, value: Any) -> bool:
        if key not in Settings.schema:
            return False
        Settings.values[key] = value
        return True

    def set_bool(self, key: str, value: bool, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, bool(value))

    def set_double(self, key: str, value: float, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, float(value))

    def set_integer(self, key: str, value: int, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, int(value))

    def set_string(self, key: str, value: str, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, str(value))

    @classmethod
    def _reset(cls) -> None:
        cls.groups = {}
        cls.schema = {}
        cls.values = {}
        cls.rejected = []
        cls.fail_reads = False


# ---------------------------------------------------------------------------
# plugin commands and background tasks
# ---------------------------------------------------------------------------


@dataclass
class RegisteredCommand:
    kind: str
    name: str
    description: str
    action: Callable[..., Any]
    is_valid: Optional[Callable[..., bool]]


class PluginCommand:
    registered: List[RegisteredCommand] = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Callable[..., Any], is_valid: Any) -> None:
        if not callable(action) or (is_valid is not None and not callable(is_valid)):
            raise TypeError("action and is_valid must be callable")
        cls.registered.append(RegisteredCommand(kind, name, description, action, is_valid))

    @classmethod
    def register(cls, name: str, description: str, action: Callable[..., Any],
                 is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("view", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Callable[..., Any],
                             is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("address", name, description, action, is_valid)

    @classmethod
    def register_for_function(cls, name: str, description: str, action: Callable[..., Any],
                              is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("function", name, description, action, is_valid)

    @classmethod
    def _reset(cls) -> None:
        cls.registered = []


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self._progress = initial_progress_text
        self._can_cancel = can_cancel
        self._cancelled = False
        self._finished = False
        self.progress_history: List[str] = []

    @property
    def progress(self) -> str:
        return self._progress

    @progress.setter
    def progress(self, value: str) -> None:
        self._progress = str(value)
        self.progress_history.append(self._progress)
        limit = BackgroundTaskThread.auto_cancel_after
        if limit is not None and len(self.progress_history) >= limit:
            self._cancelled = True

    @property
    def can_cancel(self) -> bool:
        return self._can_cancel

    @property
    def finished(self) -> bool:
        return self._finished

    def finish(self) -> None:
        self._finished = True

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    def cancel(self) -> None:
        self._cancelled = True


class BackgroundTaskThread(BackgroundTask):
    """Runs ``run()`` synchronously inside ``start()``."""

    started: List["BackgroundTaskThread"] = []
    auto_cancel_after: Optional[int] = None

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        super().__init__(initial_progress_text, can_cancel)

    def run(self) -> None:
        pass

    def start(self) -> None:
        BackgroundTaskThread.started.append(self)
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        pass


# ---------------------------------------------------------------------------
# interaction (scripted answers)
# ---------------------------------------------------------------------------

RESPONSES: Dict[str, List[Any]] = {}
PROMPTS: List[Tuple[str, str]] = []
#: The default file names save dialogs were opened with (in order).
SAVE_DEFAULTS: List[str] = []
MESSAGES: List[Tuple[str, str, Any]] = []
REPORTS: List[Tuple[str, str, str]] = []


def queue_response(kind: str, value: Any) -> None:
    RESPONSES.setdefault(kind, []).append(value)


def _answer(kind: str, prompt: str) -> Any:
    PROMPTS.append((kind, prompt))
    queue = RESPONSES.get(kind)
    return queue.pop(0) if queue else None


def get_open_filename_input(prompt: str, ext: str = "") -> Optional[str]:
    return _answer("open_filename", prompt)


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    SAVE_DEFAULTS.append(default_name)
    return _answer("save_filename", prompt)


def get_directory_name_input(prompt: str, default_name: str = "") -> Optional[str]:
    return _answer("directory", prompt)


def show_message_box(title: str, text: str, buttons: Any = MessageBoxButtonSet.OKButtonSet,
                     icon: Any = MessageBoxIcon.InformationIcon) -> Any:
    """Records the box; answers with a queued "message_box" response, else Yes for yes/no boxes and OK otherwise."""
    MESSAGES.append((title, text, icon))
    queue = RESPONSES.get("message_box")
    if queue:
        return queue.pop(0)
    if buttons != MessageBoxButtonSet.OKButtonSet:
        return MessageBoxButtonResult.YesButton
    return MessageBoxButtonResult.OKButton


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append((title, contents, plaintext))


def show_plain_text_report(title: str, contents: str) -> None:
    REPORTS.append((title, contents, contents))


# ---------------------------------------------------------------------------
# symbols, functions, sections, binary views
# ---------------------------------------------------------------------------


class CoreSymbol:
    def __init__(self, sym_type: SymbolType, address: int, name: str, raw_name: Optional[str] = None,
                 binding: SymbolBinding = SymbolBinding.NoBinding, auto: bool = False) -> None:
        self._type = sym_type
        self._address = address
        self._name = name
        self._raw_name = raw_name if raw_name is not None else name
        self._binding = binding
        self._auto = auto

    @property
    def type(self) -> SymbolType:
        return self._type

    @property
    def binding(self) -> SymbolBinding:
        return self._binding

    @property
    def name(self) -> str:
        return self._name

    @property
    def short_name(self) -> str:
        return self._name

    @property
    def full_name(self) -> str:
        return self._name

    @property
    def raw_name(self) -> str:
        return self._raw_name

    @property
    def address(self) -> int:
        return self._address

    @property
    def auto(self) -> bool:
        return self._auto


class Symbol(CoreSymbol):
    """``Symbol(sym_type, addr, short_name, full_name=None, raw_name=None, binding=None, namespace=None, ordinal=0)``."""

    def __init__(self, sym_type: Any, addr: int, short_name: str, full_name: Optional[str] = None,
                 raw_name: Optional[str] = None, binding: Any = None, namespace: Any = None, ordinal: int = 0) -> None:
        if isinstance(sym_type, str):
            sym_type = SymbolType[sym_type]
        super().__init__(sym_type, addr, short_name, raw_name if raw_name is not None else full_name,
                         binding if binding is not None else SymbolBinding.NoBinding)


class FileMetadata:
    def __init__(self, filename: str = "sample.exe", original_filename: Optional[str] = None,
                 session_id: int = 1) -> None:
        self.filename = filename
        self.original_filename = original_filename if original_filename is not None else filename
        self._session_id = session_id
        #: The ProjectFile the binary was opened from (None outside a project); it has a ``name``.
        self.project_file: Any = None

    @property
    def session_id(self) -> int:
        return self._session_id


class Segment:
    def __init__(self, start: int, length: int, readable: bool = True, writable: bool = False,
                 executable: bool = False) -> None:
        self._start = start
        self._length = length
        self._readable = readable
        self._writable = writable
        self._executable = executable

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + self._length

    @property
    def length(self) -> int:
        return self._length

    @property
    def readable(self) -> bool:
        return self._readable

    @property
    def writable(self) -> bool:
        return self._writable

    @property
    def executable(self) -> bool:
        return self._executable


class Section:
    def __init__(self, name: str, start: int, length: int,
                 semantics: SectionSemantics = SectionSemantics.DefaultSectionSemantics) -> None:
        self._name = name
        self._start = start
        self._length = length
        self._semantics = semantics

    @property
    def name(self) -> str:
        return self._name

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + self._length

    @property
    def length(self) -> int:
        return self._length

    @property
    def semantics(self) -> SectionSemantics:
        return self._semantics


class TagType:
    def __init__(self, name: str, icon: str) -> None:
        self.name = name
        self.icon = icon


class Tag:
    def __init__(self, tag_type: TagType, data: str) -> None:
        self.type = tag_type
        self.data = data


class Platform:
    """A named platform (the default platform of a view; None when Binary Ninja knows none)."""

    def __init__(self, name: str = "windows-x86_64") -> None:
        self.name = name


class Function:
    def __init__(self, view: "BinaryView", start: int, auto: bool = False) -> None:
        self._view = view
        self._start = start
        self._auto = auto

    @property
    def view(self) -> "BinaryView":
        return self._view

    @property
    def start(self) -> int:
        return self._start

    @property
    def name(self) -> str:
        symbol = self._view.get_symbol_at(self._start)
        return symbol.name if symbol is not None else f"sub_{self._start:x}"

    @property
    def auto(self) -> bool:
        return self._auto


class BinaryView:
    """``bytearray``-backed view (the test contract's FakeBinaryView).

    ``view_type`` is ``"Raw"`` for a file view and ``"PE"`` for a mapped PE
    image; a PE view normally has a raw ``parent_view``.
    """

    def __init__(self, data: bytes = b"", start: int = 0, view_type: str = "Raw",
                 parent_view: Optional["BinaryView"] = None, filename: str = "sample.exe",
                 original_filename: Optional[str] = None, image_base: Optional[int] = None,
                 entry_point: int = 0, segments: Optional[List[Segment]] = None,
                 sections: Optional[List[Section]] = None) -> None:
        self._data = bytearray(data)
        self._start = start
        self._view_type = view_type
        self._parent_view = parent_view
        self._file = parent_view.file if parent_view is not None else FileMetadata(filename, original_filename)
        self._image_base = image_base if image_base is not None else start
        self._entry_point = entry_point
        self._segments = segments if segments is not None else ([Segment(start, len(data))] if data else [])
        self._sections = {section.name: section for section in (sections or [])}
        self._functions: Dict[int, Function] = {}
        self._symbols: Dict[int, CoreSymbol] = {}
        self.comments: Dict[int, str] = {}
        self.metadata: Dict[str, Any] = {}
        self.transactions = 0
        self.reverted = 0
        self.reports: List[Tuple[str, str, str]] = []
        self.fail_reads = False
        self.metadata_error: Optional[Exception] = None
        self._tag_types: Dict[str, TagType] = {}
        self.tags: Dict[int, List[Tag]] = {}
        #: The default platform; set it to None to model a view whose Machine Binary Ninja does not support.
        self.platform: Optional[Platform] = Platform()

    # -- identity ---------------------------------------------------------

    @property
    def file(self) -> FileMetadata:
        return self._file

    @property
    def view_type(self) -> str:
        return self._view_type

    @property
    def project_file(self) -> Any:
        return self.file.project_file

    @property
    def parent_view(self) -> Optional["BinaryView"]:
        return self._parent_view

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + len(self._data)

    @property
    def length(self) -> int:
        return len(self._data)

    def __len__(self) -> int:
        return len(self._data)

    @property
    def image_base(self) -> int:
        return self._image_base

    @property
    def entry_point(self) -> int:
        return self._entry_point

    @property
    def segments(self) -> List[Segment]:
        return list(self._segments)

    @property
    def sections(self) -> Dict[str, Section]:
        return dict(self._sections)

    @property
    def functions(self) -> List[Function]:
        return [self._functions[address] for address in sorted(self._functions)]

    # -- data -------------------------------------------------------------

    def read(self, addr: int, length: int) -> bytes:
        if addr < 0 or length < 0:
            raise ValueError("length and address must both be positive")
        if self.fail_reads:
            return b""
        offset = addr - self._start
        if offset < 0 or offset >= len(self._data):
            return b""
        return bytes(self._data[offset:offset + length])

    def write(self, addr: int, data: bytes) -> int:
        offset = addr - self._start
        if offset < 0 or offset > len(self._data):
            return 0
        self._data[offset:offset + len(data)] = data
        return len(data)

    def is_valid_offset(self, addr: int) -> bool:
        return self._start <= addr < self._start + len(self._data)

    # -- functions and symbols -------------------------------------------

    def add_function(self, addr: int, plat: Any = None, auto_discovered: bool = False,
                     func_type: Any = None) -> Optional[Function]:
        if not self.is_valid_offset(addr):
            return None
        func = self._functions.setdefault(addr, Function(self, addr, auto=True))
        return func

    def create_user_function(self, addr: int, plat: Any = None) -> Optional[Function]:
        if plat is None and self.platform is None:  # as the real API does
            raise Exception("Attempting to call create_user_function with no specified platform")
        if not self.is_valid_offset(addr):
            return None
        return self._functions.setdefault(addr, Function(self, addr, auto=False))

    def get_function_at(self, addr: int, plat: Any = None) -> Optional[Function]:
        return self._functions.get(addr)

    def get_functions_at(self, addr: int) -> List[Function]:
        func = self._functions.get(addr)
        return [func] if func is not None else []

    def define_user_symbol(self, sym: CoreSymbol) -> None:
        self._symbols[sym.address] = sym

    def define_auto_symbol(self, sym: CoreSymbol) -> None:
        self._symbols[sym.address] = CoreSymbol(sym.type, sym.address, sym.name, sym.raw_name, sym.binding, auto=True)

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Optional[CoreSymbol]:
        return self._symbols.get(addr)

    def get_symbols_of_type(self, sym_type: SymbolType, start: Optional[int] = None, length: Optional[int] = None,
                            namespace: Any = None) -> List[CoreSymbol]:
        return [symbol for _, symbol in sorted(self._symbols.items()) if symbol.type == sym_type]

    # -- comments, metadata, undo -----------------------------------------

    # -- tags -------------------------------------------------------------

    def create_tag_type(self, name: str, icon: str) -> TagType:
        tag_type = TagType(name, icon)
        self._tag_types[name] = tag_type
        return tag_type

    def get_tag_type(self, name: str) -> Optional[TagType]:
        return self._tag_types.get(name)

    @property
    def tag_types(self) -> Dict[str, TagType]:
        return dict(self._tag_types)

    def add_tag(self, addr: int, tag_type_name: str, data: str, user: bool = True) -> None:
        tag_type = self.get_tag_type(tag_type_name)
        if tag_type is None:
            return
        self.tags.setdefault(addr, []).append(Tag(tag_type, data))

    def get_tags_at(self, addr: int, auto: Optional[bool] = None) -> List[Tag]:
        return list(self.tags.get(addr, []))

    def get_tags(self, auto: Optional[bool] = None) -> List[Tuple[int, Tag]]:
        return [(address, tag) for address, tags in sorted(self.tags.items()) for tag in tags]

    def remove_user_data_tags_of_type(self, addr: int, tag_type: str) -> None:
        kept = [tag for tag in self.tags.get(addr, []) if tag.type.name != tag_type]
        if kept:
            self.tags[addr] = kept
        else:
            self.tags.pop(addr, None)

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    @property
    def address_comments(self) -> Dict[int, str]:
        return dict(self.comments)

    def set_comment_at(self, addr: int, comment: str) -> None:
        if comment:
            self.comments[addr] = comment
        else:
            self.comments.pop(addr, None)

    def store_metadata(self, key: str, md: Any, flags: Any = None, isAuto: Optional[bool] = None) -> None:
        if not isinstance(md, (str, int, float, bool, bytes, list, dict)):
            raise TypeError("metadata values must be simple types")
        self.metadata[key] = copy.deepcopy(md)

    def query_metadata(self, key: str) -> Any:
        if self.metadata_error is not None:
            raise self.metadata_error
        if key not in self.metadata:
            raise KeyError(key)
        return copy.deepcopy(self.metadata[key])

    def remove_metadata(self, key: str) -> None:
        self.metadata.pop(key, None)

    @contextlib.contextmanager
    def undoable_transaction(self) -> Iterator[None]:
        """Changes inside the block form one undo step; an exception reverts them (as in Binary Ninja)."""
        self.transactions += 1
        snapshot = (dict(self.comments), dict(self._functions), dict(self._symbols),
                    {address: list(tags) for address, tags in self.tags.items()})
        try:
            yield
        except BaseException:
            self.comments, self._functions, self._symbols, self.tags = snapshot
            self.reverted += 1
            raise

    # -- reports ------------------------------------------------------------

    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        self.reports.append((title, contents, plaintext))

    def show_plain_text_report(self, title: str, contents: str) -> None:
        self.reports.append((title, contents, contents))


FakeBinaryView = BinaryView


class BinaryViewType:
    initial_analysis_callbacks: List[Callable[[BinaryView], None]] = []

    @staticmethod
    def add_binaryview_initial_analysis_completion_event(callback: Callable[[BinaryView], None]) -> None:
        BinaryViewType.initial_analysis_callbacks.append(callback)


# ---------------------------------------------------------------------------
# test helpers
# ---------------------------------------------------------------------------


def _reset() -> None:
    """Forget everything recorded so far (registrations, logs, prompts, messages)."""
    global UI_ENABLED, USER_DIRECTORY
    LOG.clear()
    RESPONSES.clear()
    PROMPTS.clear()
    SAVE_DEFAULTS.clear()
    MESSAGES.clear()
    REPORTS.clear()
    Settings._reset()
    PluginCommand._reset()
    BackgroundTaskThread.started = []
    BackgroundTaskThread.auto_cancel_after = None
    BinaryViewType.initial_analysis_callbacks = []
    UI_ENABLED = False
    USER_DIRECTORY = None
