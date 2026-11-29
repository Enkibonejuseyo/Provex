"""Find exported Activity routes that consume external content URIs as file names.

This is a bounded candidate analysis.  It never issues a vulnerability verdict:
the dynamic consumer probe must independently observe a file write before a
candidate can be called suspected.
"""
from collections import deque
from pathlib import Path
import re

from .dex_analysis import _reference

NS = "{http://schemas.android.com/apk/res/android}"
URI_ACTIONS = {"android.intent.action.SEND", "android.intent.action.VIEW",
               "android.intent.action.SEND_MULTIPLE"}
URI_SOURCES = ("Landroid/content/Intent;->getData(",
               "Landroid/content/Intent;->getDataString(",
               "Landroid/content/Intent;->getParcelableExtra(",
               "Landroid/content/Intent;->getClipData(")
URI_PATH_APIS = ("Landroid/net/Uri;->getPath(",
                 "Landroid/net/Uri;->getLastPathSegment(",
                 "Landroid/net/Uri;->getEncodedPath(",
                 "Landroid/net/Uri;->getEncodedSchemeSpecificPart(")
QUERY_APIS = ("Landroid/content/ContentResolver;->query(",
              "Landroid/content/ContentResolver;->openInputStream(")
WRITE_APIS = ("Ljava/io/FileOutputStream;-><init>(", "Ljava/nio/file/Files;->copy(")
MAX_REACHABLE_METHODS = 400
MAX_CALL_DEPTH = 7
INNER_CALLBACKS = {"doInBackground", "run", "call", "onPostExecute", "onProgressUpdate",
                   "onReceive", "onActivityResult", "onResult", "onSuccess"}
RUNNABLE_SCHEDULERS = ("Ljava/util/concurrent/Executor;->execute(",
                       "Ljava/util/concurrent/ExecutorService;->submit(",
                       "Ljava/util/concurrent/ThreadPoolExecutor;->execute(",
                       "Landroid/os/Handler;->post(",
                       "Landroid/os/Handler;->postDelayed(",
                       "Landroid/os/Handler;->postAtTime(",
                       "Landroid/app/Activity;->runOnUiThread(")


def _qualified(name, package):
    if not name or name.startswith(("@", "?")):
        return None
    return package + name if name.startswith(".") else package + "." + name if "." not in name else name


def _method_key(method):
    return (method.get_class_name() + "->" + method.get_name() + method.get_descriptor()).replace(" ", "")


def _method_signals(method):
    signals, called = [], []
    for offset, instruction in method.get_instructions_idx():
        name = instruction.get_name()
        reference = _reference(instruction)
        if name.startswith("invoke-"):
            if any(reference.startswith(prefix) for prefix in URI_SOURCES):
                signals.append({"kind": "intent_uri_source", "offset": offset, "api": reference})
            if any(reference.startswith(prefix) for prefix in URI_PATH_APIS):
                signals.append({"kind": "uri_path_name_source", "offset": offset, "api": reference})
            if any(reference.startswith(prefix) for prefix in QUERY_APIS):
                signals.append({"kind": "content_resolver_read", "offset": offset, "api": reference})
            if any(reference.startswith(prefix) for prefix in WRITE_APIS):
                signals.append({"kind": "file_write", "offset": offset, "api": reference})
            if reference.startswith("Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)"):
                signals.append({"kind": "joined_file_path", "offset": offset, "api": reference})
            if reference.startswith("Ljava/io/File;-><init>(Ljava/lang/String;)"):
                signals.append({"kind": "constructed_file_path", "offset": offset, "api": reference})
            called.append(reference)
        elif name in ("const-string", "const-string/jumbo"):
            operands = instruction.get_operands() or ()
            if operands and operands[-1][-1] == "_display_name":
                signals.append({"kind": "display_name_column", "offset": offset})
            if operands and operands[-1][-1] == "_data":
                signals.append({"kind": "data_column", "offset": offset})
    return signals, called


def _runnable_argument_uses(method, runnable_classes, parameter_register=None):
    """Find locally constructed Runnables passed as Runnable arguments.

    This is local register tracking, not a whole-program type inference.  It
    intentionally ignores callback classes merely mentioned in a method.
    """
    origins, initialized, uses, serial = {}, set(), set(), 0
    if parameter_register is not None:
        origins[parameter_register] = ("<runnable-parameter>", -1)
        initialized.add(origins[parameter_register])
    for _, instruction in method.get_instructions_idx():
        name = instruction.get_name()
        operands = instruction.get_operands() or ()
        registers = [item[1] for item in operands if int(item[0]) == 0]
        if name == "new-instance" and registers:
            cls = operands[-1][-1]
            serial += 1
            origins[registers[0]] = ((cls, serial) if runnable_classes is None or cls in runnable_classes
                                     else None)
        elif name.startswith("move-object") and len(registers) >= 2:
            origins[registers[0]] = origins.get(registers[1])
        elif name.startswith("invoke-"):
            reference = _reference(instruction)
            if (registers and "-><init>(" in reference and origins.get(registers[0]) is not None and
                    origins[registers[0]][0] == reference.split("->", 1)[0]):
                initialized.add(origins[registers[0]])
            argument = 0 if name.startswith("invoke-static") else 1
            if ("Ljava/lang/Runnable;" in reference and len(registers) > argument and
                    origins.get(registers[argument]) in initialized):
                cls = origins[registers[argument]][0]
                if runnable_classes is None or cls in runnable_classes:
                    uses.add((reference, cls))
        elif (registers and name != "check-cast" and
              not name.startswith(("if-", "goto", "return", "iput", "sput", "aput", "monitor-", "throw", "packed-switch", "sparse-switch", "fill-array-data"))):
            origins.pop(registers[0], None)
    return sorted(uses)


def _scheduled_runnable_targets(method, runnable_classes):
    return sorted({cls + "->run()V" for reference, cls in
                   _runnable_argument_uses(method, runnable_classes)
                   if reference.startswith(RUNNABLE_SCHEDULERS)})


def _resolve_runnable_wrappers(forwarded_calls):
    """Recognize bounded wrappers that forward their Runnable to a scheduler."""
    wrappers = set()
    for _ in range(4):
        added = {key for key, references in forwarded_calls.items()
                 if any(reference.startswith(RUNNABLE_SCHEDULERS) or reference in wrappers
                        for reference in references)}
        if added <= wrappers:
            break
        wrappers.update(added)
    return wrappers


def _intent_async_task_dispatches(method):
    """Find an AsyncTask built from getIntent() and executed in this method."""
    origins, initialized, intent_regs, dispatches = {}, {}, set(), set()
    waiting_for_intent, serial = False, 0
    for _, instruction in method.get_instructions_idx():
        name = instruction.get_name()
        operands = instruction.get_operands() or ()
        registers = [item[1] for item in operands if int(item[0]) == 0]
        if name == "new-instance" and registers:
            serial += 1
            origins[registers[0]] = (operands[-1][-1], serial)
            intent_regs.discard(registers[0])
        elif name.startswith("move-object") and len(registers) >= 2:
            origins[registers[0]] = origins.get(registers[1])
            if registers[1] in intent_regs:
                intent_regs.add(registers[0])
            else:
                intent_regs.discard(registers[0])
        elif name.startswith("move-result-object") and registers:
            origins.pop(registers[0], None)
            if waiting_for_intent:
                intent_regs.add(registers[0])
            else:
                intent_regs.discard(registers[0])
            waiting_for_intent = False
        elif name.startswith("invoke-"):
            reference = _reference(instruction)
            waiting_for_intent = reference.endswith("->getIntent()Landroid/content/Intent;")
            if (registers and "-><init>(" in reference and origins.get(registers[0]) is not None and
                    origins[registers[0]][0] == reference.split("->", 1)[0] and
                    "Landroid/content/Intent;" in reference and any(
                        reg in intent_regs for reg in registers[1:])):
                initialized[origins[registers[0]]] = reference
            if (registers and reference.startswith(("Landroid/os/AsyncTask;->execute(",
                                                    "Landroid/os/AsyncTask;->executeOnExecutor(")) and
                    origins.get(registers[0]) in initialized):
                cls = origins[registers[0]][0]
                dispatches.add((initialized[origins[registers[0]]], cls))
        elif (registers and name != "check-cast" and
              not name.startswith(("if-", "goto", "return", "iput", "sput", "aput", "monitor-", "throw", "packed-switch", "sparse-switch", "fill-array-data"))):
            origins.pop(registers[0], None)
            intent_regs.discard(registers[0])
            waiting_for_intent = False
    return sorted(dispatches)


def _uri_coroutine_dispatches(method):
    """Find a Uri-bearing continuation passed to its implemented callback API."""
    if not re.search(r"Landroid/net/Uri;\)", method.get_descriptor().replace(" ", "")):
        return []
    uri_parameter = method.get_code().get_registers_size() - 1
    origins, initialized, uses = {}, {}, set()
    serial = 0
    for _, instruction in method.get_instructions_idx():
        name = instruction.get_name()
        operands = instruction.get_operands() or ()
        registers = [item[1] for item in operands if int(item[0]) == 0]
        if name == "new-instance" and registers:
            serial += 1
            origins[registers[0]] = (operands[-1][-1], serial)
        elif name.startswith("move-object") and len(registers) >= 2:
            origins[registers[0]] = origins.get(registers[1])
        elif name.startswith("invoke-"):
            reference = _reference(instruction)
            if (registers and "-><init>(" in reference and origins.get(registers[0]) is not None and
                    origins[registers[0]][0] == reference.split("->", 1)[0] and
                    "Landroid/net/Uri;" in reference and uri_parameter in registers[1:]):
                initialized[origins[registers[0]]] = reference
            elif "-><init>(" not in reference:
                for reg in registers:
                    token = origins.get(reg)
                    if token in initialized:
                        uses.add((initialized[token], token[0], reference))
        elif (registers and name != "check-cast" and
              not name.startswith(("if-", "goto", "return", "iput", "sput", "aput", "monitor-", "throw", "packed-switch", "sparse-switch", "fill-array-data"))):
            origins.pop(registers[0], None)
    return sorted(uses)


def _activity_routes(manifest):
    package = manifest.get("package", "")
    application = manifest.find("application")
    if application is None:
        return []
    routes = []
    for node in application:
        if node.tag not in ("activity", "activity-alias"):
            continue
        name = _qualified(node.get(NS + "name"), package)
        target = _qualified(node.get(NS + "targetActivity"), package) if node.tag == "activity-alias" else name
        if not name or not target:
            continue
        actions = sorted({action.get(NS + "name") for intent_filter in node.findall("intent-filter")
                          for action in intent_filter.findall("action") if action.get(NS + "name") in URI_ACTIONS})
        exported = node.get(NS + "exported")
        if not actions or exported == "false" or exported is None and not node.findall("intent-filter"):
            continue
        types = sorted({data.get(NS + "mimeType") for intent_filter in node.findall("intent-filter")
                        for data in intent_filter.findall("data") if data.get(NS + "mimeType")})
        routes.append({"component": name, "target_class": target, "actions": actions,
                       "mime_types": types, "exported": exported == "true" or exported is None})
    return routes


def analyze_consumer_apks(apk_paths):
    """Return structural Activity candidates from one base APK and its splits."""
    from androguard.core.apk import APK
    from androguard.core.axml import AXMLPrinter
    from androguard.core.dex import DEX

    paths = [Path(path) for path in apk_paths]
    if not paths:
        raise ValueError("at_least_one_apk_required")
    apks = [APK(str(path), skip_analysis=True) for path in paths]
    bases = [(path, apk) for path, apk in zip(paths, apks)
             if not AXMLPrinter(apk.get_file("AndroidManifest.xml")).get_xml_obj().get("split")]
    if len(bases) != 1:
        raise ValueError("exactly_one_base_apk_required")
    manifest = AXMLPrinter(bases[0][1].get_file("AndroidManifest.xml")).get_xml_obj()
    package = manifest.get("package")
    if not package or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+", package):
        raise ValueError("invalid_apk_package")
    routes = _activity_routes(manifest)
    methods, class_parents, class_interfaces, class_methods = {}, {}, {}, {}
    forwarded_calls = {}
    route_classes = {"L" + route["target_class"].replace(".", "/") + ";" for route in routes}
    activity_task_dispatches = {}
    for path, apk in zip(paths, apks):
        for dex_name in apk.get_dex_names():
            dex = DEX(apk.get_file(dex_name))
            for cls in dex.get_classes():
                class_parents[cls.get_name()] = cls.get_superclassname()
                class_interfaces[cls.get_name()] = cls.get_interfaces()
                for method in cls.get_methods():
                    if method.get_code() is not None:
                        key = _method_key(method)
                        class_methods.setdefault(cls.get_name(), []).append(key)
                        signals, called = _method_signals(method)
                        coroutine_uses = (_uri_coroutine_dispatches(method)
                                          if "Landroid/net/Uri;" in key and any(
                                              "-><init>(" in call and "Landroid/net/Uri;" in call
                                              for call in called) else [])
                        if cls.get_name() in route_classes and any(
                                call.startswith(("Landroid/os/AsyncTask;->execute(",
                                                 "Landroid/os/AsyncTask;->executeOnExecutor("))
                                for call in called):
                            activity_task_dispatches[key] = _intent_async_task_dispatches(method)
                        runnable_calls = any("Ljava/lang/Runnable;" in call for call in called)
                        scheduled_uses = (_runnable_argument_uses(method, None)
                                          if runnable_calls else [])
                        if (runnable_calls and method.get_descriptor().replace(" ", "").startswith(
                                "(Ljava/lang/Runnable;)")):
                            parameter = method.get_code().get_registers_size() - 1
                            forwarded_calls[key] = {reference for reference, cls in
                                                    _runnable_argument_uses(method, None, parameter)
                                                    if cls == "<runnable-parameter>"}
                        methods[key] = {"class": cls.get_name(), "dex_file": dex_name,
                                        "apk_file": path.name, "signals": signals,
                                        "called": called, "scheduled_uses": scheduled_uses,
                                        "coroutine_uses": coroutine_uses}
    wrappers = _resolve_runnable_wrappers(forwarded_calls)
    def is_runnable(cls):
        for _ in range(8):
            if "Ljava/lang/Runnable;" in class_interfaces.get(cls, ()):
                return True
            cls = class_parents.get(cls)
            if cls is None:
                break
        return False

    def is_async_task(cls):
        for _ in range(8):
            if cls == "Landroid/os/AsyncTask;":
                return True
            cls = class_parents.get(cls)
            if cls is None:
                break
        return False

    for method in methods.values():
        method["scheduled"] = sorted({cls + "->run()V" for reference, cls in method.pop("scheduled_uses")
                                      if (reference.startswith(RUNNABLE_SCHEDULERS) or reference in wrappers)
                                      and cls + "->run()V" in methods and is_runnable(cls)})
        method["coroutines"] = sorted({key for constructor, cls, reference in method.pop("coroutine_uses")
                                       for interface in class_interfaces.get(cls, ())
                                       for key in class_methods.get(cls, ())
                                       if "invokeSuspend(" in key and interface in reference})
    for key, dispatches in activity_task_dispatches.items():
        activity_task_dispatches[key] = [(constructor, cls) for constructor, cls in dispatches
                                         if is_async_task(cls)]
    # A Runnable or coroutine can dispatch to a generated same-class lambda
    # without a direct invoke from the method that creates it.  Keep these
    # edges bounded and labelled in the resulting call path.
    lambda_edges = {}
    for key in methods:
        owner, member = key.split("->", 1)
        name = member.split("(", 1)[0]
        if "$lambda$" in name:
            base = name.split("$lambda$", 1)[0]
        elif name.startswith("lambda$") and "$" in name[7:]:
            base = name.split("$", 2)[1]
        else:
            continue
        lambda_edges.setdefault(owner + "->" + base, []).append(key)
    for edges in lambda_edges.values():
        edges.sort()

    def reachable(starts, start_paths=None, virtual_target=None):
        start_paths = start_paths or {}
        overrides, ancestors = {}, set()
        if virtual_target in class_parents:
            overrides = {key.split("->", 1)[1]: key for key in class_methods.get(virtual_target, ())}
            ancestor = class_parents[virtual_target]
            for _ in range(10):
                if ancestor is None or ancestor in ancestors:
                    break
                ancestors.add(ancestor)
                ancestor = class_parents.get(ancestor)
        queue = deque((key, 0, start_paths.get(key, [key])) for key in starts)
        seen, evidence, paths_by_signal, all_paths = set(), {}, {}, {}
        while queue and len(seen) < MAX_REACHABLE_METHODS:
            key, depth, chain = queue.popleft()
            if key in seen or key not in methods:
                continue
            seen.add(key)
            method = methods[key]
            for signal in method["signals"]:
                kind = signal["kind"]
                evidence.setdefault(kind, []).append({"method": key, "dex_file": method["dex_file"], **signal})
                paths_by_signal.setdefault(kind, chain)
                all_paths.setdefault(kind, []).append(chain)
            if depth < MAX_CALL_DEPTH:
                owner, member = key.split("->", 1)
                method_name = member.split("(", 1)[0]
                virtual = [overrides[called.split("->", 1)[1]] for called in method["called"]
                           if owner in ancestors and called.startswith(owner + "->")
                           and called.split("->", 1)[1] in overrides]
                followed = (virtual + method["coroutines"] + method["called"] + method["scheduled"] +
                            lambda_edges.get(owner + "->" + method_name, [])[:12])
                for called in followed:
                    if called in methods and called not in seen:
                        entry = (called, depth + 1, chain + [called])
                        if (any(signal["kind"] == "file_write" for signal in method["signals"]) and
                                any(signal["kind"] == "display_name_column"
                                    for signal in methods[called]["signals"])):
                            queue.appendleft(entry)
                        else:
                            queue.append(entry)
        name_methods = {item["method"] for kind in
                        ("display_name_column", "data_column", "uri_path_name_source")
                        for item in evidence.get(kind, [])}
        if name_methods and "file_write" in all_paths:
            paths_by_signal["file_write"] = max(
                all_paths["file_write"],
                key=lambda chain: (len(name_methods.intersection(chain)), -len(chain)))
        return seen, evidence, paths_by_signal

    def reachable_lifecycle(starts, callback_paths=None, virtual_target=None):
        """Give each entry point its own method budget, then select a full path."""
        callback_paths = callback_paths or {}
        results = []
        for start in starts:
            related = {key: chain for key, chain in callback_paths.items() if chain[0] == start}
            results.append(reachable([start, *related], related, virtual_target))
        full = [result for result in results if _name_sources(result[1])]
        if full:
            # Combine only complete per-entrypoint paths.  This preserves all
            # independently supported name sources without creating a source
            # to sink shape from two incomplete lifecycle branches.
            full.sort(key=lambda result: (
                "display_name" in _name_sources(result[1]),
                len(_name_sources(result[1]))), reverse=True)
            visited, evidence, paths = set(), {}, {}
            for branch_seen, branch_evidence, branch_paths in full:
                visited.update(branch_seen)
                for kind, entries in branch_evidence.items():
                    evidence.setdefault(kind, []).extend(entries)
                    paths.setdefault(kind, branch_paths[kind])
            return visited, evidence, paths
        if results:
            return max(results, key=lambda result: (
                "intent_uri_source" in result[1], len(result[1])))
        return set(), {}, {}

    # Framework module registrations often dispatch the Activity's Intent to
    # a handler without a direct DEX call edge.  Keep a separately labelled
    # candidate when an Intent-taking handler itself reaches the full source to
    # sink shape.  Dynamic execution must prove that a particular Activity
    # actually invokes it.
    module_hotspots = None
    def find_module_hotspots():
        nonlocal module_hotspots
        if module_hotspots is not None:
            return module_hotspots
        module_hotspots = []
        handler_starts = [key for key, method in methods.items()
                          if "Landroid/content/Intent;" in key
                          and any(item["kind"] == "intent_uri_source" for item in method["signals"])]
        for start in handler_starts[:200]:
            _, signals, paths = reachable([start])
            if _name_sources(signals):
                module_hotspots.append((start, signals, paths))
        return module_hotspots

    def candidate_sources(signals):
        return _name_sources(signals)
    candidates, unresolved_routes = [], []
    for route in routes:
        target = "L" + route["target_class"].replace(".", "/") + ";"
        lifecycle = {"onCreate", "onNewIntent", "onActivityResult", "onResume", "onStart"}
        starts = []
        owner = target
        for _ in range(6):
            if owner not in class_parents:
                break
            starts = [key for key in class_methods.get(owner, [])
                      if key.split("->", 1)[1].split("(", 1)[0] in lifecycle]
            if starts:
                break
            owner = class_parents[owner]
        seen, evidence, paths_by_signal = reachable_lifecycle(starts, virtual_target=target)
        linkage = "activity_call_graph"
        sources = candidate_sources(evidence)
        if not sources:
            # Java/Kotlin Activity handlers often create an anonymous AsyncTask
            # or Runnable; the framework dispatches its callback without an
            # explicit DEX invoke edge.  Only attach inner classes constructed
            # by this Activity's lifecycle methods.
            callback_paths = {}
            for start in starts:
                inner_prefix = start.split("->", 1)[0][:-1] + "$"
                for called in methods[start]["called"]:
                    if not called.startswith(inner_prefix) or "-><init>(" not in called:
                        continue
                    inner_class = called.split("->", 1)[0]
                    for key in methods:
                        if not key.startswith(inner_class + "->"):
                            continue
                        method_name = key.split("->", 1)[1].split("(", 1)[0]
                        if method_name in INNER_CALLBACKS:
                            callback_paths[key] = [start, called, key]
            if callback_paths:
                seen, evidence, paths_by_signal = reachable_lifecycle(starts, callback_paths, target)
                sources = candidate_sources(evidence)
                if sources:
                    linkage = "activity_inner_callback"
        if not sources:
            # An obfuscated UI callback may start an AsyncTask from another
            # method of this Activity.  Require the Activity method to pass
            # its own Intent into a constructed and executed task, then keep
            # the missing lifecycle callback edge explicit in the label.
            for activity_method in class_methods.get(target, []):
                for constructor, task_class in activity_task_dispatches.get(activity_method, []):
                    for task_start in class_methods.get(task_class, []):
                        if task_start.split("->", 1)[1].split("(", 1)[0] != "doInBackground":
                            continue
                        chain = [activity_method, constructor, task_start]
                        task_seen, task_evidence, task_paths = reachable([task_start], {task_start: chain})
                        task_sources = candidate_sources(task_evidence)
                        if task_sources:
                            seen, evidence, paths_by_signal = task_seen, task_evidence, task_paths
                            sources = task_sources
                            linkage = "activity_async_task_dispatch_unresolved"
                            break
                    if sources:
                        break
                if sources:
                    break
        if not sources:
            unresolved_routes.append((route, seen, evidence, paths_by_signal))
        if sources:
            if linkage == "activity_call_graph" and any(
                    "->invokeSuspend(" in key for chain in paths_by_signal.values() for key in chain):
                linkage = "activity_coroutine_dispatch"
            if linkage == "activity_call_graph" and any(
                    b in methods[a]["scheduled"]
                    for chain in paths_by_signal.values() for a, b in zip(chain, chain[1:])
                    if a in methods):
                linkage = "activity_scheduled_runnable"
            if linkage == "activity_call_graph" and any(
                    "$lambda$" in key or "->lambda$" in key
                    for source in sources for kind in
                    ({"display_name": ("display_name_column",),
                      "data_column": ("data_column",),
                      "uri_path": ("uri_path_name_source",)}[source])
                    for key in paths_by_signal[kind]):
                linkage = "activity_lambda_callback"
            required = {"intent_uri_source", "file_write"}
            if "display_name" in sources: required |= {"content_resolver_read", "display_name_column"}
            if "data_column" in sources: required |= {"content_resolver_read", "data_column"}
            if "uri_path" in sources: required |= {"uri_path_name_source"}
            required |= {"joined_file_path"} if "joined_file_path" in evidence else {"constructed_file_path"}
            candidates.append({**route, "kind": "external_uri_name_file_write",
                               "name_sources": sources,
                               "analysis_status": "candidate", "linkage": linkage, "signals": evidence,
                               "call_paths": {kind: paths_by_signal[kind] for kind in required},
                               "reachability_limit_hit": len(seen) >= MAX_REACHABLE_METHODS,
                               "verdict": "not_evaluated"})
    # Run uncertain module registration search only when no concrete Activity
    # route reaches the sink.  This avoids spraying the same module hypothesis
    # across unrelated aliases in large apps.
    if not candidates and unresolved_routes and find_module_hotspots():
        _, hotspot_evidence, hotspot_paths = module_hotspots[0]
        sources = _name_sources(hotspot_evidence)
        required = {"intent_uri_source", "file_write"}
        if "display_name" in sources: required |= {"content_resolver_read", "display_name_column"}
        if "data_column" in sources: required |= {"content_resolver_read", "data_column"}
        if "uri_path" in sources: required |= {"uri_path_name_source"}
        required.add("joined_file_path" if "joined_file_path" in hotspot_evidence else
                     "constructed_file_path")
        for route, seen, _, _ in unresolved_routes:
            candidates.append({**route, "kind": "external_uri_name_file_write",
                               "name_sources": sources, "analysis_status": "candidate",
                               "linkage": "intent_handler_registration_unresolved",
                               "signals": hotspot_evidence,
                               "call_paths": {kind: hotspot_paths[kind] for kind in required},
                               "reachability_limit_hit": len(seen) >= MAX_REACHABLE_METHODS,
                               "verdict": "not_evaluated"})
    if not candidates and unresolved_routes:
        # Kotlin coroutines receive a Uri through their constructor and run
        # later as a continuation.  The Activity-to-continuation edge is not
        # explicit in DEX.  Hypothesize it only when the exported Activity has
        # an Intent URI source and a single coroutine method contains the
        # resolver, name, file path and write shape.  Runtime evidence remains
        # mandatory before calling it a finding.
        uri_owners = {key.split("->", 1)[0] for key in methods
                      if "-><init>(Landroid/net/Uri;" in key}
        hotspots = []
        for key, method in methods.items():
            if method["class"] not in uri_owners:
                continue
            kinds = {signal["kind"] for signal in method["signals"]}
            if ({"content_resolver_read", "display_name_column", "file_write"} <= kinds and
                    {"joined_file_path", "constructed_file_path"} & kinds):
                hotspots.append((key, method))
        if len(hotspots) == 1:
            key, method = hotspots[0]
            for route, seen, route_evidence, route_paths in unresolved_routes:
                if "intent_uri_source" not in route_evidence:
                    continue
                evidence = {kind: list(items) for kind, items in route_evidence.items()}
                signal_paths = dict(route_paths)
                for signal in method["signals"]:
                    kind = signal["kind"]
                    evidence.setdefault(kind, []).append({"method": key, "dex_file": method["dex_file"],
                                                            **signal})
                    signal_paths.setdefault(kind, [key])
                sources = _name_sources(evidence)
                if not sources:
                    continue
                required = {"intent_uri_source", "content_resolver_read", "display_name_column", "file_write"}
                required.add("joined_file_path" if "joined_file_path" in evidence else "constructed_file_path")
                candidates.append({**route, "kind": "external_uri_name_file_write",
                                   "name_sources": sources, "analysis_status": "candidate",
                                   "linkage": "uri_coroutine_dispatch_unresolved", "signals": evidence,
                                   "call_paths": {kind: signal_paths[kind] for kind in required},
                                   "reachability_limit_hit": len(seen) >= MAX_REACHABLE_METHODS,
                                   "verdict": "not_evaluated"})
    return {"document_type": "provex.consumer_targets", "schema_version": 1,
            "package_name": package, "apk_files": [path.name for path in paths],
            "candidates": candidates, "vulnerability_verdict": "not_evaluated"}


def _name_sources(signals):
    keys = signals.keys()
    if not ({"intent_uri_source", "file_write"} <= keys and
            {"joined_file_path", "constructed_file_path"} & keys):
        return []
    sources = []
    if {"content_resolver_read", "display_name_column"} <= keys:
        sources.append("display_name")
    if {"content_resolver_read", "data_column"} <= keys:
        sources.append("data_column")
    if "uri_path_name_source" in keys:
        sources.append("uri_path")
    return sources
