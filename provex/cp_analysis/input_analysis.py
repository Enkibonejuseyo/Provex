"""Bounded may-flow analysis of Provider inputs, never a vulnerability verdict.

Registers are joined over a control-flow graph. Unknown calls and incomplete
dispatch are retained as limitations rather than treated as sanitizers.
"""
from collections import deque
from dataclasses import dataclass, replace
import json
import re
from .contract import SQL_BUNDLE_KEYS, ENTRY_OPERATIONS
from .dex_analysis import _reference as reference, class_lineage

UNKNOWN = object()
MAX_STEPS = 4000
MAX_DEPTH = 2
MAX_ARRAY_ELEMENTS = 64
FILE_STRATEGIES = {"Landroidx/core/content/FileProvider$PathStrategy;",
                   "Landroid/support/v4/content/FileProvider$PathStrategy;"}


def parameter_types(descriptor):
    return re.findall(r"\[*L[^;]+;|\[*[ZBCSIJFD]", descriptor.replace(" ", "").split(")", 1)[0][1:])


@dataclass(frozen=True)
class Source:
    location: str
    index: object = None
    key: object = None
    api: str = "provider_parameter"
    origin: tuple = ()

    def as_dict(self):
        return {"location": self.location, "index": self.index, "key": self.key, "source_api": self.api,
                "code_location": dict(self.origin) if self.origin else None}


@dataclass(frozen=True)
class Value:
    sources: frozenset = frozenset()
    stages: frozenset = frozenset()
    constant: object = UNKNOWN
    alias: object = None
    kind: str = "unknown"
    elements: tuple = ()
    key_sources: frozenset = frozenset()


EMPTY = Value()


@dataclass(frozen=True)
class ExcludedCodes:
    """An open-ended matcher result with specific impossible codes."""
    codes: frozenset


def exception_edges(code, instructions, dispatch=None):
    """Conservative typed/catch-all edges; DEX addresses use 16-bit units."""
    handlers = code.get_handlers()
    by_offset = {h.get_off() - handlers.get_off(): h for h in handlers.get_list()}
    edges = {}
    for item in code.get_tries():
        handler = by_offset[item.get_handler_off()]
        targets = {pair.get_addr() * 2 for pair in handler.get_handlers()}
        typed = [(pair.CM.get_type(pair.get_type_idx()) if hasattr(pair, "CM") else "unknown", pair.get_addr() * 2) for pair in handler.get_handlers()]
        if handler.get_size() <= 0: targets.add(handler.get_catch_all_addr() * 2)
        if handler.get_size() <= 0: typed.append((None, handler.get_catch_all_addr() * 2))
        if not targets or not targets <= instructions.keys(): raise ValueError("Invalid exception target")
        start, end = item.get_start_addr() * 2, (item.get_start_addr() + item.get_insn_count()) * 2
        for offset, instruction in instructions.items():
            name = instruction.get_name()
            throwing = name.startswith(("invoke-", "new-", "aget", "aput", "iget", "iput", "sget", "sput", "div-", "rem-", "monitor-")) or name in ("throw", "check-cast", "array-length", "const-class", "fill-array-data")
            if start <= offset < end and throwing:
                edges.setdefault(offset, set()).update(targets)
                if dispatch is not None: dispatch[offset] = typed
    return edges


def explicit_throw_targets(thrown, handlers, parents):
    """Prune only when the explicitly thrown class ancestry is known."""
    builtins = {"Ljava/lang/IllegalArgumentException;": "Ljava/lang/RuntimeException;",
                "Ljava/lang/SecurityException;": "Ljava/lang/RuntimeException;",
                "Ljava/lang/RuntimeException;": "Ljava/lang/Exception;",
                "Ljava/io/FileNotFoundException;": "Ljava/io/IOException;",
                "Ljava/io/IOException;": "Ljava/lang/Exception;",
                "Ljava/lang/Exception;": "Ljava/lang/Throwable;",
                "Ljava/lang/Error;": "Ljava/lang/Throwable;", "Ljava/lang/Throwable;": "Ljava/lang/Object;"}
    lineage, current = set(), thrown
    while current and current not in lineage:
        lineage.add(current)
        if current == "Ljava/lang/Object;": break
        current = parents.get(current, builtins.get(current))
    complete, targets = "Ljava/lang/Object;" in lineage, set()
    for caught, target in handlers:
        if caught is None or caught in lineage:
            targets.add(target)
            break
        if not complete or caught == "unknown": targets.add(target)
    return targets


def combine(*values, stage=None):
    sources = frozenset(s for v in values for s in v.sources)
    stages = frozenset(s for v in values for s in v.stages)
    if stage:
        stages |= {stage}
    return Value(sources, stages, key_sources=frozenset(s for v in values for s in v.key_sources))


def join(left, right):
    constant = left.constant if type(left.constant) is type(right.constant) and left.constant == right.constant else UNKNOWN
    if left.kind == right.kind == "matcher_routes" and left.alias != right.alias: constant = UNKNOWN
    if left.kind == right.kind == "matcher_routes" and left.alias == right.alias and isinstance(left.constant, frozenset) and isinstance(right.constant, frozenset):
        constant = left.constant | right.constant
    if left.kind == right.kind == "matcher_routes" and left.alias == right.alias:
        a, b = left.constant, right.constant
        if isinstance(a, ExcludedCodes) and isinstance(b, ExcludedCodes):
            constant = ExcludedCodes(a.codes & b.codes)
        elif isinstance(a, ExcludedCodes) and isinstance(b, frozenset):
            constant = ExcludedCodes(a.codes - b)
        elif isinstance(b, ExcludedCodes) and isinstance(a, frozenset):
            constant = ExcludedCodes(b.codes - a)
    if left.kind == right.kind == "path_conditions" and isinstance(left.constant, frozenset) and isinstance(right.constant, frozenset):
        constant = left.constant & right.constant
    return replace(combine(left, right), constant=constant,
                   alias=left.alias if left.alias == right.alias else None,
                   kind=left.kind if left.kind == right.kind else "unknown",
                   elements=tuple((index, join(dict(left.elements).get(index, EMPTY), dict(right.elements).get(index, EMPTY)))
                                  for index in sorted(dict(left.elements).keys() | dict(right.elements).keys(), key=repr)))


def entry_registers(method, incoming=None, entry_location=None):
    code = method.get_code()
    if code is None:
        return {}
    start = code.get_registers_size() - code.get_ins_size()
    static = bool(method.get_access_flags() & 8)
    types = parameter_types(method.get_descriptor())
    if incoming is not None:
        registers, position = {}, 0
        if not static:
            registers[start] = incoming[0] if incoming else EMPTY
            start += 1
            position = 1
        for item in types:
            registers[start] = incoming[position] if position < len(incoming) else EMPTY
            width = 2 if item in ("J", "D") else 1
            position += width
            start += width
        return registers
    registers = {}
    if not static:
        start += 1
    classic = types[:5] == ["Landroid/net/Uri;", "[Ljava/lang/String;", "Ljava/lang/String;", "[Ljava/lang/String;", "Ljava/lang/String;"]
    method_name = method.get_name()
    for index, item in enumerate(types):
        location = None
        if index == 0 and item == "Landroid/net/Uri;":
            location = "uri"
        elif method_name == "query" and classic:
            location = {1: "projection", 2: "where", 3: "selection_args", 4: "sort"}.get(index)
        elif method_name == "query" and index == 1 and item == "[Ljava/lang/String;":
            location = "projection"
        elif method_name in ("query", "update", "delete") and item == "Landroid/os/Bundle;":
            location = "query_bundle"
        elif method_name in ("insert", "bulkInsert", "update") and item in ("Landroid/content/ContentValues;", "[Landroid/content/ContentValues;"):
            location = "values"
        elif method_name in ("update", "delete") and index >= (2 if method_name == "update" else 1):
            location = "where" if item == "Ljava/lang/String;" else "selection_args" if item == "[Ljava/lang/String;" else None
        elif method_name == "call":
            shift = 1 if len(types) == 4 else 0
            location = {shift: "call_method", shift + 1: "call_arg", shift + 2: "extras"}.get(index)
        if location:
            origin = tuple((entry_location or {}).items())
            mutable = item.startswith("[") or item in ("Landroid/content/ContentValues;", "Landroid/os/Bundle;")
            registers[start] = Value(frozenset({Source(location, origin=origin)}), alias=("parameter", id(method), start) if mutable else None,
                                     kind="array" if item.startswith("[") else "content_values" if location == "values" else "unknown",
                                     key_sources=frozenset({Source("values_key", origin=origin)}) if location == "values" else frozenset())
        start += 2 if item in ("J", "D") else 1
    return registers


class FlowAnalyzer:
    def __init__(self, methods, fields=None, matcher_fields=None, parents=None):
        self.methods = methods
        self.fields = fields or {}
        self.matcher_fields = matcher_fields
        self.parents = parents or {}
        self.flows, self.issues, self.entries = [], [], []
        self.steps = 0
        self.entry_operation = None
        self.entry_point = None

    def issue(self, code, location):
        entry = {"code": code, "code_location": location}
        if entry not in self.issues:
            self.issues.append(entry)

    def sink(self, value, api, role, argument, location, category, routes=UNKNOWN):
        for source in sorted(value.sources, key=repr):
            # URI itself is not an SQL argument until a modeled extractor is used.
            handling = "bound_parameter" if role in ("bound_arguments", "bound_values") else "file_path_input" if category == "file" else "sql_expression_input"
            flow = {"category": category, "source": source.as_dict(),
                    "operation": self.entry_operation, "entry_point": self.entry_point,
                    "sink": {"api": api, "argument_index": argument, "role": role, "code_location": location},
                    "handling": handling, "transformations": sorted(value.stages),
                    "confidence": "low" if value.stages & {"unmodeled_call", "unmodeled_instruction"} else "medium",
                    "flow_semantics": "may_flow", "vulnerability_verdict": "not_evaluated"}
            flow["routing"] = {"match_codes": sorted(routes) if isinstance(routes, frozenset) else None,
                               "matcher_id": getattr(self, "route_identity", None),
                               "association": "match_code_candidate" if isinstance(routes, frozenset) else "unconstrained"}
            if isinstance(routes, ExcludedCodes):
                flow["routing"]["excluded_match_codes"] = sorted(routes.codes)
            flow["path_conditions"] = [{"api": api, "expected_result": truth, "code_location": dict(origin),
                                        "interpretation": "observed_guard_not_proven_sanitizer"}
                                       for api, truth, origin in sorted(getattr(self, "path_context", frozenset()), key=repr)]
            if flow not in self.flows:
                self.flows.append(flow)

    def analyze(self, key, incoming=None, depth=0, stack=(), route_context=UNKNOWN, route_identity=None, path_context=frozenset()):
        self.last_effects = None
        if depth > MAX_DEPTH or key in stack:
            self.issue("CALL_DEPTH_OR_RECURSION_LIMIT", self.methods[key][2] | {"offset": 0})
            return combine(*(incoming or []), stage="unmodeled_call")
        method, pairs, location = self.methods[key]
        if method.get_code() is None:
            self.issue("METHOD_BODY_UNAVAILABLE", location | {"offset": 0})
            return combine(*(incoming or []), stage="unmodeled_call")
        instructions = dict(pairs)
        if not instructions:
            return EMPTY
        offsets = list(instructions)
        following = dict(zip(offsets, offsets[1:]))
        states = {offsets[0]: entry_registers(method, incoming, location | {"offset": 0})}
        states[offsets[0]][-2] = Value(constant=route_context, kind="matcher_routes", alias=route_identity)
        states[offsets[0]][-3] = Value(constant=path_context, kind="path_conditions")
        queue, returned = deque([offsets[0]]), None
        effects = {}
        incoming_aliases = {v.alias for v in incoming or [] if v.alias is not None}
        complete = True
        code = method.get_code()
        exceptional, exception_dispatch = {}, {}
        if getattr(code, "get_tries_size", lambda: 0)():
            try: exceptional = exception_edges(code, instructions, exception_dispatch)
            except (AttributeError, KeyError, TypeError, ValueError):
                self.issue("EXCEPTION_HANDLERS_UNRESOLVED", location | {"offset": 0})
        while queue:
            offset = queue.popleft()
            self.steps += 1
            if self.steps > MAX_STEPS:
                self.issue("INPUT_FLOW_STEP_LIMIT", location | {"offset": offset})
                complete = False
                break
            instruction = instructions[offset]
            name, operands = instruction.get_name(), instruction.get_operands() or ()
            regs = [o[1] for o in operands if o[0] == 0]
            ref = reference(instruction)
            state = dict(states[offset])
            before = dict(state)
            before.pop(-1, None)
            pending = state.pop(-1, EMPTY)
            here = location | {"offset": offset}
            routes = state.get(-2, EMPTY).constant
            self.route_identity = state.get(-2, EMPTY).alias
            self.path_context = state.get(-3, EMPTY).constant
            if not isinstance(self.path_context, frozenset): self.path_context = frozenset()
            values = [state.get(r, EMPTY) for r in regs]

            def update_alias(value, updated):
                if value.alias is not None:
                    for reg, old in list(state.items()):
                        if old.alias == value.alias:
                            state[reg] = updated

            if name.startswith("invoke-"):
                receiver = values[0] if values else EMPTY
                result = EMPTY
                owner, _, signature = ref.partition("->")
                function = signature.split("(", 1)[0]
                if owner == "Landroid/net/Uri;" and function in ("getLastPathSegment", "getPathSegments", "getPath", "getEncodedPath", "getQueryParameter", "toString"):
                    if any(s.location == "uri" for s in receiver.sources):
                        if function == "getLastPathSegment": source = Source("path", "last", api=ref, origin=tuple(here.items()))
                        elif function == "getPathSegments": source = Source("path_segments", api=ref, origin=tuple(here.items()))
                        elif function == "getQueryParameter": source = Source("query", key=values[1].constant if len(values) > 1 and isinstance(values[1].constant, str) else None, api=ref, origin=tuple(here.items()))
                        else: source = Source("uri" if function == "toString" else "uri_path", api=ref, origin=tuple(here.items()))
                        result = Value(frozenset({source}), receiver.stages)
                elif owner in ("Ljava/util/List;", "Ljava/util/ArrayList;") and function == "get":
                    index = values[1].constant if len(values) > 1 and type(values[1].constant) is int else None
                    if index is not None and index < 0:
                        self.issue("INVALID_CONSTANT_PATH_INDEX", here)
                    else:
                        result = replace(receiver, sources=frozenset(replace(s, location="path", index=index, api=ref, origin=tuple(here.items())) if s.location == "path_segments" else s for s in receiver.sources))
                elif owner == "Landroid/os/Bundle;" and function.startswith("get"):
                    names = {v: k for k, v in SQL_BUNDLE_KEYS.items()}
                    argument = values[1].constant if len(values) > 1 else UNKNOWN
                    if any(s.location == "query_bundle" for s in receiver.sources):
                        result = Value(frozenset({Source(names.get(argument, "query_bundle"), api=ref, origin=tuple(here.items()))}))
                    elif any(s.location == "extras" for s in receiver.sources):
                        result = Value(frozenset({Source("extras", key=argument if isinstance(argument, str) else None, api=ref, origin=tuple(here.items()))}))
                elif owner == "Landroid/content/ContentValues;":
                    if function == "<init>":
                        result = replace(combine(*values[1:]), alias=receiver.alias, kind="content_values")
                        update_alias(receiver, result)
                    elif function in ("put", "putNull") and len(values) >= 2:
                        data = values[2] if len(values) > 2 else EMPTY
                        result = replace(combine(receiver, data), alias=receiver.alias, kind="content_values", key_sources=receiver.key_sources | values[1].sources)
                        update_alias(receiver, result)
                        if receiver.alias is None and regs: state[regs[0]] = result
                    elif function == "clear":
                        update_alias(receiver, Value(alias=receiver.alias, kind="content_values"))
                    elif function.startswith("get") and len(values) > 1:
                        key_value = values[1].constant
                        result = replace(receiver, alias=None, kind="unknown", elements=(), key_sources=frozenset(),
                            sources=frozenset(replace(s, key=key_value if isinstance(key_value, str) else None, api=ref, origin=tuple(here.items())) if s.location == "values" else s for s in receiver.sources))
                    elif function in ("keySet", "valueSet"):
                        result = Value(receiver.key_sources if function == "keySet" else receiver.sources, receiver.stages,
                                       kind="value_keys" if function == "keySet" else "value_entries", key_sources=receiver.key_sources)
                    elif receiver.sources or receiver.key_sources:
                        self.issue("UNMODELED_TAINTED_CALL", here)
                        result = combine(receiver, stage="unmodeled_call")
                elif owner in ("Ljava/util/Set;", "Ljava/util/Iterator;") and function in ("iterator", "next") and receiver.kind in ("value_keys", "value_entries"):
                    result = receiver
                elif owner == "Ljava/util/Map$Entry;" and receiver.kind == "value_entries" and function in ("getKey", "getValue"):
                    result = Value(receiver.key_sources if function == "getKey" else receiver.sources, receiver.stages)
                elif owner in ("Ljava/lang/StringBuilder;", "Ljava/lang/StringBuffer;"):
                    if function == "<init>":
                        result = replace(combine(*values[1:]), alias=receiver.alias, kind="builder")
                        update_alias(receiver, result)
                    elif function == "append":
                        result = replace(combine(*values, stage="string_concatenation"), alias=receiver.alias, kind="builder")
                        update_alias(receiver, result)
                    elif function == "toString": result = receiver
                    else:
                        result = combine(*values, stage="unmodeled_call")
                        update_alias(receiver, replace(result, alias=receiver.alias, kind=receiver.kind))
                        if result.sources: self.issue("UNMODELED_TAINTED_CALL", here)
                elif owner == "Ljava/lang/String;" and function in ("concat", "substring", "replace", "replaceAll", "trim", "toString", "valueOf"):
                    result = combine(*values, stage="string_" + function)
                elif owner == "Landroid/net/Uri;" and function in ("decode", "encode"):
                    result = combine(*values, stage="uri_" + function)
                elif owner in ("Ljava/lang/Integer;", "Ljava/lang/Long;") and function in ("parseInt", "parseLong", "valueOf", "toString"):
                    result = combine(*values, stage="numeric_conversion")
                elif owner == "Landroid/content/ContentUris;" and function == "parseId":
                    result = Value(frozenset({Source("path", "last", api=ref, origin=tuple(here.items()))}), frozenset({"numeric_conversion"})) if any(v.sources for v in values) else EMPTY
                elif owner in FILE_STRATEGIES and function == "getFileForUri":
                    result = Value(frozenset({Source("file_relative_path", api=ref, origin=tuple(here.items()))}), frozenset({"fileprovider_path_strategy"})) if any(v.sources for v in values[1:]) else EMPTY
                    self.issue("FILEPROVIDER_STRATEGY_DISPATCH_NOT_PROVEN", here)
                elif owner == "Ljava/io/File;" and function == "<init>":
                    result = replace(combine(*values[1:], stage="file_construction"), alias=receiver.alias, kind="file")
                    update_alias(receiver, result)
                elif owner == "Ljava/io/File;" and function in ("getCanonicalFile", "getCanonicalPath", "getAbsolutePath", "getPath", "getName"):
                    result = replace(receiver, stages=receiver.stages | {"file_" + function})
                elif owner == "Landroid/database/sqlite/SQLiteDatabase;" and function in ("rawQuery", "rawQueryWithFactory", "execSQL", "compileStatement", "query", "queryWithFactory", "insert", "insertOrThrow", "insertWithOnConflict", "replace", "replaceOrThrow", "update", "updateWithOnConflict", "delete"):
                    args = values[1:]
                    roles = []
                    if function in ("rawQuery", "execSQL", "compileStatement"):
                        roles = [(0, "sql_text"), (1, "bound_arguments")]
                    elif function == "rawQueryWithFactory": roles = [(1, "sql_text"), (2, "bound_arguments")]
                    elif function in ("update", "updateWithOnConflict", "delete") or function.startswith(("insert", "replace")):
                        roles = [(0, "table"), (1 if function == "delete" else 2, "selection"), (2 if function == "delete" else 3, "bound_arguments")] if function in ("update", "updateWithOnConflict", "delete") else [(0, "table"), (1, "column_name")]
                        value_index = 1 if function.startswith("update") else 2 if function.startswith(("insert", "replace")) else None
                        if value_index is not None and value_index < len(args):
                            self.sink(args[value_index], ref, "bound_values", value_index, here, "sql", routes)
                            self.sink(Value(args[value_index].key_sources, args[value_index].stages), ref, "column_names", value_index, here, "sql", routes)
                    else:
                        shift = 1 if function == "queryWithFactory" else 0
                        types = parameter_types("(" + signature.split("(", 1)[1])
                        if len(types) > shift and types[shift] == "Z": shift += 1
                        roles = [(shift, "table"), (shift + 1, "projection"), (shift + 2, "selection"),
                                 (shift + 3, "bound_arguments"), (shift + 4, "group_by"), (shift + 5, "having"), (shift + 6, "sort_order")]
                    for position, role in roles:
                        if position < len(args): self.sink(args[position], ref, role, position, here, "sql", routes)
                elif owner == "Landroid/database/sqlite/SQLiteQueryBuilder;" and function in ("query", "setTables", "appendWhere", "update", "delete", "insert"):
                    args = values[1:]
                    if function in ("update", "delete", "insert"):
                        shift = 1 if function == "delete" else 2
                        roles = [] if function == "insert" else [(shift, "selection"), (shift + 1, "bound_arguments")]
                        if function != "delete" and len(args) > 1:
                            self.sink(args[1], ref, "bound_values", 1, here, "sql", routes)
                            self.sink(Value(args[1].key_sources, args[1].stages), ref, "column_names", 1, here, "sql", routes)
                    else:
                        roles = [(0, "table")] if function == "setTables" else [(0, "builder_where_clause")] if function == "appendWhere" else [(1, "projection"), (2, "selection"), (3, "bound_arguments"), (4, "group_by"), (5, "having"), (6, "sort_order")]
                    for position, role in roles:
                        if position < len(args): self.sink(args[position], ref, role, position, here, "sql", routes)
                elif owner == "Landroidx/sqlite/db/SupportSQLiteQueryBuilder;" and function in ("builder", "columns", "selection", "orderBy", "groupBy", "having", "limit", "distinct", "create"):
                    # Preserve each fluent field until an executed query. A
                    # builder receiver can also arrive from an unanalyzed call.
                    if function == "builder":
                        fields = {"table": values[0]} if values else {}
                        result = Value(alias=(key, offset), kind="support_sqlite_builder",
                                       elements=tuple(sorted(fields.items())))
                    else:
                        fields = dict(receiver.elements) if receiver.kind == "support_sqlite_builder" else {}
                        roles = {"columns": ("projection", 1), "selection": ("selection", 1),
                                 "orderBy": ("sort_order", 1), "groupBy": ("group_by", 1),
                                 "having": ("having", 1), "limit": ("limit", 1)}
                        if function == "selection" and len(values) > 2:
                            fields["bound_arguments"] = values[2]
                        if function in roles:
                            role, position = roles[function]
                            if len(values) > position: fields[role] = values[position]
                        if function == "distinct":
                            pass  # Boolean builder option does not contain SQL text.
                        if function == "create":
                            result = Value(kind="support_sqlite_query", elements=tuple(sorted(fields.items())))
                        else:
                            result = Value(alias=receiver.alias if receiver.alias is not None else (key, offset),
                                           kind="support_sqlite_builder",
                                           elements=tuple(sorted(fields.items())))
                            update_alias(receiver, result)
                elif owner == "Landroidx/sqlite/db/SupportSQLiteDatabase;" and function == "query":
                    if len(values) > 1 and values[1].kind == "support_sqlite_query":
                        for role, value in values[1].elements:
                            self.sink(value, ref, role, 0, here, "sql", routes)
                    elif len(values) > 1 and values[1].sources:
                        self.sink(values[1], ref, "sql_query", 0, here, "sql", routes)
                    elif any(v.sources for v in values[1:]):
                        self.issue("UNMODELED_TAINTED_CALL", here)
                        result = combine(*values[1:], stage="unmodeled_call")
                elif owner in ("Ljava/io/FileInputStream;", "Ljava/io/FileReader;", "Ljava/io/RandomAccessFile;") and function == "<init>":
                    if len(values) > 1: self.sink(values[1], ref, "file_path", 0, here, "file", routes)
                elif owner == "Landroid/os/ParcelFileDescriptor;" and function == "open":
                    if values: self.sink(values[0], ref, "file_path", 0, here, "file", routes)
                elif owner == "Landroid/content/UriMatcher;" and function == "match":
                    result = Value(kind="matcher_result", alias=receiver.alias)
                elif owner == "Landroid/util/Log;" and function in ("v", "d", "i", "w", "e", "wtf", "println", "isLoggable") or owner == "Landroid/database/Cursor;" and function == "setNotificationUri":
                    pass  # Logging/notifications consume inputs without mutating them.
                elif owner in ("Ljava/lang/IllegalArgumentException;", "Ljava/lang/SecurityException;") and function == "<init>":
                    pass
                elif owner in ("Landroid/content/UriMatcher;", "Lkotlin/jvm/internal/Intrinsics;", "Landroid/database/MatrixCursor;"):
                    pass  # Routing, null checks and cursor output are not SQL/file sinks.
                elif function in ("startsWith", "endsWith", "equals") and owner == "Ljava/lang/String;":
                    if any(v.sources for v in values):
                        self.issue("PREDICATE_OBSERVED_NOT_PROVEN_SANITIZER", here)
                        result = replace(combine(*values), kind="predicate", alias=(ref, tuple(here.items())))
                elif ref in self.methods and self.methods[ref][0].get_code() is not None:
                    if any(v.sources for v in values):
                        caller_identity = self.route_identity
                        caller_path = self.path_context
                        result = self.analyze(ref, values, depth + 1, stack + (key,), route_context=routes, route_identity=self.route_identity, path_context=caller_path)
                        helper_effects = self.last_effects
                        self.route_identity = caller_identity
                        self.path_context = caller_path
                        for value in values:
                            if value.alias is not None:
                                if helper_effects is not None and value.alias in helper_effects:
                                    update_alias(value, helper_effects[value.alias])
                                else:
                                    self.issue("INTERPROCEDURAL_MUTATION_NOT_MODELED", here)
                                    update_alias(value, replace(combine(*values, stage="unmodeled_call"), alias=value.alias, kind=value.kind))
                elif any(v.sources for v in values):
                    self.issue("UNMODELED_TAINTED_CALL", here)
                    result = combine(*values, stage="unmodeled_call")
                    for register, value in zip(regs, values):
                        if value.alias is not None:
                            update_alias(value, replace(result, alias=value.alias, kind=value.kind))
                        elif value.sources:
                            state[register] = replace(value, stages=value.stages | {"unmodeled_call"})
                state[-1] = result
            elif name in ("const-string", "const-string/jumbo") and regs:
                state[regs[0]] = Value(constant=operands[-1][2])
            elif name in ("const/4", "const/16", "const", "const/high16") and regs:
                state[regs[0]] = Value(constant=operands[1][1])
            elif name.startswith("move-result") and regs: state[regs[0]] = pending
            elif name.startswith(("move-object", "move/from16", "move/16")) or name == "move":
                if len(regs) == 2: state[regs[0]] = state.get(regs[1], EMPTY)
            elif name == "new-instance" and regs:
                state[regs[0]] = Value(alias=str(location) + ":" + str(offset) if ref == "Landroid/content/UriMatcher;" else (key, offset), kind="instance:" + ref)
            elif name == "new-array" and regs:
                state[regs[0]] = Value(alias=(key, offset), kind="array", constant=values[1].constant if len(values) > 1 else UNKNOWN)
            elif name.startswith("filled-new-array"):
                state[-1] = replace(combine(*values), alias=(key, offset), kind="array", constant=len(values), elements=tuple((i, replace(v, elements=())) for i, v in enumerate(values[:MAX_ARRAY_ELEMENTS])))
            elif name.startswith("aput") and len(regs) == 3:
                array, value = state.get(regs[1], EMPTY), state.get(regs[0], EMPTY)
                index = state.get(regs[2], EMPTY).constant
                elements = dict(array.elements)
                if type(index) is int and 0 <= index < MAX_ARRAY_ELEMENTS: elements[index] = replace(value, elements=())
                else: elements = {i: join(old, value) for i, old in elements.items()}
                update_alias(array, replace(combine(array, value), alias=array.alias, kind="array", constant=array.constant, elements=tuple(sorted(elements.items()))))
            elif name.startswith("aget") and len(regs) == 3:
                array, index = state.get(regs[1], EMPTY), state.get(regs[2], EMPTY).constant
                if type(index) is int and index < 0:
                    self.issue("INVALID_CONSTANT_ARRAY_INDEX", here)
                    state[regs[0]] = EMPTY
                else:
                    selected = dict(array.elements).get(index, array) if type(index) is int else array
                    state[regs[0]] = replace(selected, alias=None, kind="unknown", elements=(), sources=frozenset(replace(s, index=index if type(index) is int else None) if s.location in ("projection", "selection_args") else s for s in selected.sources))
            elif name.startswith(("sget", "iget")) and regs:
                static = name.startswith("sget")
                state[regs[0]] = Value(constant=self.fields.get(ref, UNKNOWN)) if static else EMPTY
                if ref.endswith("Landroid/content/UriMatcher;"):
                    known = ref in self.matcher_fields if self.matcher_fields is not None else static
                    if known: state[regs[0]] = Value(kind="matcher_instance", alias=ref)
                    else: self.issue("MATCHER_FIELD_IDENTITY_UNRESOLVED", here)
                if (not static or ref not in self.fields) and ref.endswith(("Ljava/lang/String;", "Landroid/net/Uri;", "Ljava/io/File;")):
                    self.issue("FIELD_VALUE_NOT_MODELED", here)
            elif name.startswith("return"):
                if regs: returned = join(returned, state.get(regs[0], EMPTY)) if returned is not None else state.get(regs[0], EMPTY)
                for value in state.values():
                    if value.alias in incoming_aliases:
                        effects[value.alias] = join(effects[value.alias], value) if value.alias in effects else value
            elif name.startswith(("sput", "iput")):
                if values and values[0].sources: self.issue("TAINTED_FIELD_STORE_NOT_MODELED", here)
            elif name.startswith(("if-", "goto")) or name in ("nop", "check-cast", "packed-switch", "sparse-switch", "throw"):
                pass
            elif name == "move-exception":
                if regs: state[regs[0]] = EMPTY
            elif regs:
                # Unknown instructions must not silently erase a possible input.
                result = combine(*values, stage="unmodeled_instruction")
                state[regs[0]] = result if result.sources else EMPTY
                if result.sources: self.issue("UNMODELED_TAINTED_INSTRUCTION", here)

            successors = [following[offset]] if offset in following else []
            edge_routes = {}
            edge_conditions = {}
            branch_matcher = next((v for v in values if v.kind == "matcher_result"), None)
            branch_identity = branch_matcher.alias if branch_matcher else self.route_identity
            if branch_matcher is not None and branch_identity != self.route_identity: routes = UNKNOWN
            if name.startswith(("return", "throw")): successors = []
            elif name.startswith("goto"): successors = [offset + instruction.get_ref_off() * 2]
            elif name.startswith("if-"):
                target = offset + instruction.get_ref_off() * 2
                successors.append(target)
                if len(values) == 1 and values[0].kind == "predicate" and name in ("if-eqz", "if-nez"):
                    api, origin = values[0].alias
                    edge_conditions[target] = self.path_context | {(api, name == "if-nez", origin)}
                    edge_conditions[following.get(offset)] = self.path_context | {(api, name == "if-eqz", origin)}
                numeric = [v.constant for v in values if v.kind == "unknown" and type(v.constant) is int]
                if len(numeric) == len(values) and len(numeric) in (1, 2):
                    left, right = (numeric[0], numeric[1]) if len(numeric) == 2 else (numeric[0], 0)
                    relation = name.removeprefix("if-").removesuffix("z")
                    outcome = {"eq": left == right, "ne": left != right, "lt": left < right, "le": left <= right, "gt": left > right, "ge": left >= right}.get(relation)
                    if outcome is not None: successors = [target] if outcome else [following[offset]] if offset in following else []
                comparison = None
                if len(values) == 2:
                    if values[0].kind == "matcher_result" and type(values[1].constant) is int: comparison = values[1].constant
                    elif values[1].kind == "matcher_result" and type(values[0].constant) is int: comparison = values[0].constant
                elif len(values) == 1 and values[0].kind == "matcher_result": comparison = 0
                if comparison is not None and name in ("if-eq", "if-ne", "if-eqz", "if-nez"):
                    equal_edge = target if name in ("if-eq", "if-eqz") else following.get(offset)
                    edge_routes[equal_edge] = (frozenset() if isinstance(routes, ExcludedCodes) and comparison in routes.codes else
                        frozenset({comparison}) if not isinstance(routes, frozenset) else routes & {comparison})
                    for successor in successors:
                        if successor != equal_edge:
                            edge_routes[successor] = routes - {comparison} if isinstance(routes, frozenset) else ExcludedCodes((routes.codes if isinstance(routes, ExcludedCodes) else frozenset()) | {comparison})
            elif name in ("packed-switch", "sparse-switch"):
                payload = instructions.get(offset + instruction.get_ref_off() * 2)
                if payload is not None and hasattr(payload, "get_targets"):
                    successors.extend(offset + target * 2 for target in payload.get_targets())
                    if values and values[0].kind == "matcher_result" and hasattr(payload, "get_keys"):
                        for code_value, target in zip(payload.get_keys(), payload.get_targets()):
                            address = offset + target * 2
                            allowed = set() if isinstance(routes, ExcludedCodes) and code_value in routes.codes else {code_value} if not isinstance(routes, frozenset) else routes & {code_value}
                            edge_routes[address] = edge_routes.get(address, frozenset()) | allowed
                        default_address = following.get(offset)
                        if default_address in successors:
                            case_routes = edge_routes.get(default_address, frozenset())
                            if isinstance(routes, frozenset):
                                default_routes = routes - set(payload.get_keys())
                                edge_routes[default_address] = case_routes | default_routes
                            else:
                                excluded = routes.codes if isinstance(routes, ExcludedCodes) else frozenset()
                                edge_routes[default_address] = ExcludedCodes(
                                    (excluded | set(payload.get_keys())) - case_routes)
                    elif values and type(values[0].constant) is int and values[0].kind == "unknown" and hasattr(payload, "get_keys"):
                        choices = dict(zip(payload.get_keys(), payload.get_targets()))
                        successors = [offset + choices[values[0].constant] * 2] if values[0].constant in choices else [following[offset]] if offset in following else []
                else: self.issue("SWITCH_TARGETS_UNRESOLVED", here)
            if name == "throw" and values and values[0].kind.startswith("instance:") and offset in exception_dispatch:
                exceptional[offset] = explicit_throw_targets(values[0].kind.removeprefix("instance:"), exception_dispatch[offset], self.parents)
            normal_successors = set(successors)
            successors = list(normal_successors | exceptional.get(offset, set()))
            for successor in successors:
                if successor not in instructions:
                    self.issue("CONTROL_FLOW_TARGET_UNRESOLVED", here)
                    continue
                child = state
                if successor in exceptional.get(offset, set()):
                    child = {reg: replace(value, stages=value.stages | {"exception_path"}) if value.sources else value for reg, value in before.items()}
                    if successor in normal_successors:
                        child = {reg: join(child.get(reg, EMPTY), state.get(reg, EMPTY)) for reg in child.keys() | state.keys()}
                if successor in edge_routes:
                    if not edge_routes[successor]: continue
                    child = dict(state)
                    child[-2] = Value(constant=edge_routes[successor], kind="matcher_routes", alias=branch_identity)
                if successor in edge_conditions:
                    child = dict(child)
                    child[-3] = Value(constant=edge_conditions[successor], kind="path_conditions")
                old = states.get(successor)
                merged = child if old is None else {reg: join(old.get(reg, EMPTY), child.get(reg, EMPTY)) for reg in old.keys() | child.keys()}
                if old is None or merged != old:
                    states[successor] = merged
                    queue.append(successor)
        self.last_effects = effects if complete else None
        return returned if returned is not None else EMPTY


def analyze_provider_inputs(methods, parents, provider_classes, fields=None, *, matcher_fields=None):
    reports = {}
    for provider in provider_classes:
        analyzer = FlowAnalyzer(methods, fields, matcher_fields, parents)
        lineage = class_lineage(provider, parents)
        entries, inventory, seen, inventory_seen = [], [], set(), set()
        for cls in lineage:
            for key, (method, _, location) in methods.items():
                signature = method.get_name(), method.get_descriptor().replace(" ", "")
                if location["class_name"] != cls or method.get_name() not in ("query", "openFile", "openAssetFile", "openTypedAssetFile", "call", "insert", "bulkInsert", "update", "delete", "getType", "canonicalize", "uncanonicalize", "applyBatch", "refresh"): continue
                supported = method.get_name() in ENTRY_OPERATIONS
                if signature not in inventory_seen:
                    inventory_seen.add(signature)
                    inventory.append({"code_location": location | {"offset": 0}, "input_flow_supported": supported,
                                      "scope": "query_and_file_read" if supported and ENTRY_OPERATIONS[method.get_name()] in ("query", "read") else "provider_entry_inputs" if supported else "metadata_only"})
                signature = method.get_name(), method.get_descriptor()
                if not supported or signature in seen: continue
                seen.add(signature)
                types = parameter_types(method.get_descriptor())
                if not types or (method.get_name() != "call" and types[0] != "Landroid/net/Uri;"): continue
                before = len(analyzer.flows)
                analyzer.entry_operation = ENTRY_OPERATIONS[method.get_name()]
                analyzer.entry_point = location | {"offset": 0}
                analyzer.steps = 0  # Bound each entry independently, including its helpers.
                analyzer.analyze(key)
                entries.append({"operation": analyzer.entry_operation,
                                "code_location": location | {"offset": 0}, "flow_count": len(analyzer.flows) - before})
        grouped = {}
        for flow in analyzer.flows:
            identity = json.dumps({k: v for k, v in flow.items() if k not in ("routing", "path_conditions")}, sort_keys=True)
            identity += json.dumps(flow["routing"].get("matcher_id"))
            if identity not in grouped:
                grouped[identity] = flow
            else:
                before = grouped[identity]["routing"]["match_codes"]
                after = flow["routing"]["match_codes"]
                codes = sorted(set(before) | set(after)) if before is not None and after is not None else None
                grouped[identity]["routing"]["match_codes"] = codes
                grouped[identity]["routing"]["association"] = "match_code_candidate" if codes is not None else "unconstrained"
                left_excluded = set(grouped[identity]["routing"].get("excluded_match_codes", []))
                right_excluded = set(flow["routing"].get("excluded_match_codes", []))
                excluded = left_excluded & right_excluded if before is None and after is None else left_excluded - set(after or []) if before is None else right_excluded - set(before or [])
                if excluded:
                    grouped[identity]["routing"]["excluded_match_codes"] = sorted(excluded)
                else:
                    grouped[identity]["routing"].pop("excluded_match_codes", None)
                grouped[identity]["path_conditions"] = [c for c in grouped[identity]["path_conditions"] if c in flow["path_conditions"]]
        analyzer.flows = list(grouped.values())
        for entry in entries:
            entry["flow_count"] = sum(f["entry_point"] == entry["code_location"] for f in analyzer.flows)
        reports[provider] = {"status": "partial" if analyzer.issues else "analyzed" if entries else "not_analyzed",
                             "scope": "bounded_may_flow", "entry_points": entries,
                             "method_inventory": inventory,
                             "flows": sorted(analyzer.flows, key=lambda f: json.dumps(f, sort_keys=True)),
                             "issues": analyzer.issues,
                             "summary": {"sql_expression_flows": sum(f["handling"] == "sql_expression_input" for f in analyzer.flows),
                                         "bound_argument_flows": sum(f["handling"] == "bound_parameter" for f in analyzer.flows),
                                         "file_path_flows": sum(f["category"] == "file" for f in analyzer.flows)},
                             "vulnerability_verdict": "not_evaluated"}
    return reports
