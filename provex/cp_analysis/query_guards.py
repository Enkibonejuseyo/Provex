"""Recover simple, literal ContentProvider query preconditions.

These are request recipes, not findings. An APK can contain an unreachable or
misleading comparison, so the ordinary-app probe must verify every recipe.
"""
from __future__ import annotations


QUERY_SIGNATURE = (
    "(Landroid/net/Uri;[Ljava/lang/String;Ljava/lang/String;"
    "[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;"
)
EQUALS = "Ljava/lang/String;->equals(Ljava/lang/Object;)Z"


def _regs(instruction):
    return [item[1] for item in instruction.get_operands() or () if item[0] == 0]


def _literal(instruction):
    return next((item[2] for item in instruction.get_operands() or ()
                 if len(item) > 2 and isinstance(item[2], str)), None)


def _number(instruction):
    return next((item[1] for item in instruction.get_operands() or ()
                 if item[0] == 1), None)


def _recipe(method):
    descriptor = method.get_descriptor().replace(" ", "")
    if (method.get_code() is None or descriptor != QUERY_SIGNATURE
            or not method.get_name().startswith("query")):
        return None
    code = method.get_code()
    first = code.get_registers_size() - code.get_ins_size()
    if code.get_ins_size() != 6:
        return None
    values = {first + 3: ("selection",), first + 4: ("selection_args",)}
    selection, arg0 = [], []
    for offset, ins in method.get_instructions_idx():
        if offset > 512:
            break
        name = ins.get_name()
        regs = _regs(ins)
        if name.startswith("invoke-"):
            if EQUALS in str(ins.get_output()) and len(regs) >= 2:
                left, right = values.get(regs[0]), values.get(regs[1])
                pair = {left, right}
                if ("selection",) in pair:
                    literal = right if left == ("selection",) else left
                    if literal and literal[0] == "literal":
                        selection.append((literal[1], offset))
                if ("arg0",) in pair:
                    literal = right if left == ("arg0",) else left
                    if literal and literal[0] == "literal":
                        arg0.append((literal[1], offset))
            continue
        if not regs:
            continue
        target = regs[0]
        if name.startswith("const-string"):
            value = _literal(ins)
            values[target] = ("literal", value) if value is not None else None
        elif name.startswith("const/"):
            values[target] = ("number", _number(ins))
        elif name.startswith("move-object") and len(regs) >= 2:
            values[target] = values.get(regs[1])
        elif name == "aget-object" and len(regs) >= 3:
            values[target] = (("arg0",) if values.get(regs[1]) == ("selection_args",)
                              and values.get(regs[2]) == ("number", 0) else None)
        elif not name.startswith(("if-", "return", "iput", "aput")):
            values.pop(target, None)
    if len(selection) != 1 or len(arg0) != 1:
        return None
    where, where_offset = selection[0]
    argument, arg_offset = arg0[0]
    if (not isinstance(where, str) or not isinstance(argument, str)
            or not where or where.count("?") != 1 or "\0" in where or len(where) > 128
            or "\0" in argument or len(argument) > 128
            or where_offset >= arg_offset or arg_offset - where_offset > 128):
        return None
    return {"where": where, "selection_args": [argument],
            "evidence_offsets": [where_offset, arg_offset]}


def collect_query_guards(dex_files, provider_classes):
    """Collect unambiguous equality-pair recipes from declared Provider code."""
    declared = set(provider_classes)
    results = []
    for dex_name, dex in dex_files:
        for cls in dex.get_classes():
            if cls.get_name() not in declared:
                continue
            methods = list(cls.get_methods())
            own_cursor_methods = {}
            for helper in methods:
                if not helper.get_descriptor().replace(" ", "").endswith(
                        ")Landroid/database/Cursor;") or helper.get_code() is None:
                    continue
                calls = [ins.get_output() for _, ins in helper.get_instructions_idx()
                         if ins.get_name().startswith("invoke-")]
                if (any("Landroid/database/MatrixCursor;-><init>(" in call for call in calls)
                        and any("Landroid/database/MatrixCursor;->addRow(" in call
                                or "Landroid/database/MatrixCursor$RowBuilder;->add(" in call
                                for call in calls)):
                    own_cursor_methods[helper.get_name() + helper.get_descriptor().replace(" ", "")] = helper
            for method in methods:
                recipe = _recipe(method)
                if recipe is not None:
                    linked = sorted(
                        helper.get_name() for signature, helper in own_cursor_methods.items()
                        if any(cls.get_name() + "->" + signature in ins.get_output()
                               for _, ins in method.get_instructions_idx()
                               if ins.get_name().startswith("invoke-")))
                    results.append({"provider_class": cls.get_name(),
                                    "code_location": {"dex_file": dex_name,
                                                      "class_name": cls.get_name(),
                                                      "method_name": method.get_name(),
                                                      "method_descriptor": method.get_descriptor(),
                                                      "offset": recipe["evidence_offsets"][0]},
                                    "cursor_helper_methods": linked,
                                    **recipe})
    return results
