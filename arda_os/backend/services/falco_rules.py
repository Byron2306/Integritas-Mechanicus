"""Falco-style detection rules over Arda events (Falco mechanism).

Borrowed mechanism: falcosecurity/falco rules -- declarative `condition`
expressions over enriched syscall event fields (`evt.type`, `proc.name`,
`fd.name`, …), reusable `macro`s and `list`s, `append:` tuning semantics,
named priorities (EMERGENCY…DEBUG) and `%field` output templating.

Arda previously had governance prose and ad-hoc checks but no detection
rule language. This module implements a Falco condition subset
(and/or/not, parentheses, =, !=, <, >, <=, >=, contains, startswith,
endswith, in, exists; macro/list expansion; append semantics) evaluated
against normalized event dicts (see tracee_pipeline.normalize_event,
which emits Falco-compatible dotted field names). It is deliberately a
subset: unsupported constructs raise FalcoRuleError at load time rather
than silently never matching. For production-grade Falco rulesets, run
the upstream Falco engine; this gives Arda an in-tree, testable ruleset
in the same vocabulary.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

PRIORITY_ORDER = ["EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG"]
# Falco also accepts DEBUG/INFO aliases in output; normalize INFO->INFORMATIONAL naming kept simple.


class FalcoRuleError(ValueError):
    pass


# --------------------------------------------------------------------------
# Tokenizer + parser
# --------------------------------------------------------------------------

_TOKEN_RE = re.compile(r"""
    (?P<ws>\s+)
  | (?P<lparen>\()
  | (?P<rparen>\))
  | (?P<comma>,)
  | (?P<op>!=|<=|>=|=|<|>)
  | (?P<string>'[^']*'|"[^"]*")
  | (?P<number>-?\d+(?:\.\d+)?)
  | (?P<word>[A-Za-z_][A-Za-z0-9_.]*|/[A-Za-z0-9_./\-]+)
""", re.VERBOSE)

_KEYWORDS = {"and", "or", "not", "in", "contains", "startswith", "endswith", "exists", "icoscontains"}


@dataclass
class _Token:
    kind: str
    text: str


def _tokenize(condition: str) -> List[_Token]:
    tokens: List[_Token] = []
    pos = 0
    while pos < len(condition):
        match = _TOKEN_RE.match(condition, pos)
        if not match:
            raise FalcoRuleError(f"cannot tokenize condition at {condition[pos:pos+24]!r}")
        pos = match.end()
        kind = match.lastgroup
        if kind == "ws":
            continue
        tokens.append(_Token(kind, match.group()))
    tokens.append(_Token("eof", ""))
    return tokens


@dataclass
class _Node:
    kind: str  # or/and/not/compare/macro/field_exists/const
    value: Any = None
    left: Optional["_Node"] = None
    right: Optional["_Node"] = None


class _Parser:
    def __init__(self, tokens: List[_Token]) -> None:
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> _Token:
        return self.tokens[self.pos]

    def next(self) -> _Token:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> _Node:
        node = self.parse_or()
        if self.peek().kind != "eof":
            raise FalcoRuleError(f"unexpected trailing token {self.peek().text!r}")
        return node

    def parse_or(self) -> _Node:
        node = self.parse_and()
        while self.peek().kind == "word" and self.peek().text == "or":
            self.next()
            node = _Node("or", left=node, right=self.parse_and())
        return node

    def parse_and(self) -> _Node:
        node = self.parse_not()
        while self.peek().kind == "word" and self.peek().text == "and":
            self.next()
            node = _Node("and", left=node, right=self.parse_not())
        return node

    def parse_not(self) -> _Node:
        if self.peek().kind == "word" and self.peek().text == "not":
            self.next()
            return _Node("not", left=self.parse_not())
        return self.parse_atom()

    def parse_atom(self) -> _Node:
        tok = self.peek()
        if tok.kind == "lparen":
            self.next()
            node = self.parse_or()
            if self.next().kind != "rparen":
                raise FalcoRuleError("expected closing parenthesis")
            return node
        if tok.kind != "word":
            raise FalcoRuleError(f"expected field or macro, got {tok.text!r}")
        word = self.next().text
        # Macro reference: bare word not followed by a comparison operator
        # (and/or/)/eof terminators mean this word is a macro name).
        nxt = self.peek()
        if nxt.kind in ("rparen", "eof") or nxt.kind == "comma":
            return _Node("macro", value=word)
        if nxt.kind == "word" and nxt.text in ("and", "or"):
            return _Node("macro", value=word)
        is_keyword_op = nxt.kind == "word" and nxt.text in _KEYWORDS
        if nxt.kind not in ("op",) and not is_keyword_op:
            return _Node("macro", value=word)
        # exists (postfix)
        if nxt.kind == "word" and nxt.text == "exists":
            self.next()
            return _Node("field_exists", value=word)
        # in (...)
        if nxt.kind == "word" and nxt.text == "in":
            self.next()
            values = self.parse_value_list()
            return _Node("compare", value=(word, "in", values))
        # word operators
        if nxt.kind == "word" and nxt.text in ("contains", "startswith", "endswith"):
            op = self.next().text
            return _Node("compare", value=(word, op, self.parse_value()))
        # symbolic operators
        if nxt.kind == "op":
            op = self.next().text
            return _Node("compare", value=(word, op, self.parse_value()))
        raise FalcoRuleError(f"expected operator after field {word!r}")

    def parse_value(self) -> Any:
        tok = self.next()
        if tok.kind == "string":
            return tok.text[1:-1]
        if tok.kind == "number":
            return float(tok.text) if "." in tok.text else int(tok.text)
        if tok.kind == "word":
            if tok.text == "true":
                return True
            if tok.text == "false":
                return False
            return tok.text
        raise FalcoRuleError(f"expected value, got {tok.text!r}")

    def parse_value_list(self) -> List[Any]:
        if self.next().kind != "lparen":
            raise FalcoRuleError("expected '(' after 'in'")
        values: List[Any] = []
        if self.peek().kind == "rparen":
            self.next()
            return values
        while True:
            values.append(self.parse_value())
            tok = self.next()
            if tok.kind == "comma":
                continue
            if tok.kind == "rparen":
                return values
            raise FalcoRuleError(f"expected ',' or ')' in list, got {tok.text!r}")


def parse_condition(condition: str) -> _Node:
    return _Parser(_tokenize(condition)).parse()


# --------------------------------------------------------------------------
# Evaluation
# --------------------------------------------------------------------------

def _field_value(fields: Dict[str, Any], name: str) -> Any:
    if name in fields:
        return fields[name]
    # nested dict fallback: proc.name -> fields["proc"]["name"]
    cursor: Any = fields
    for part in name.split("."):
        if isinstance(cursor, dict) and part in cursor:
            cursor = cursor[part]
        else:
            return None
    return cursor


def _coerce_compare(actual: Any, op: str, expected: Any) -> bool:
    if op == "in":
        return actual in expected
    if actual is None:
        return False
    if op == "exists":
        return True
    # numeric comparison when both sides look numeric
    try:
        if isinstance(expected, (int, float)) and not isinstance(expected, bool):
            actual_num = float(actual)  # type: ignore[arg-type]
            if op == "=":
                return actual_num == float(expected)
            if op == "!=":
                return actual_num != float(expected)
            if op == "<":
                return actual_num < float(expected)
            if op == ">":
                return actual_num > float(expected)
            if op == "<=":
                return actual_num <= float(expected)
            if op == ">=":
                return actual_num >= float(expected)
    except (TypeError, ValueError):
        pass
    a, e = str(actual), str(expected)
    if op == "=":
        return a == e
    if op == "!=":
        return a != e
    if op == "<":
        return a < e
    if op == ">":
        return a > e
    if op == "<=":
        return a <= e
    if op == ">=":
        return a >= e
    if op == "contains":
        return e in a
    if op == "startswith":
        return a.startswith(e)
    if op == "endswith":
        return a.endswith(e)
    raise FalcoRuleError(f"unsupported operator {op}")


@dataclass
class FalcoRule:
    name: str
    condition: str = ""
    output: str = ""
    priority: str = "INFO"
    tags: List[str] = field(default_factory=list)
    ast: Optional[_Node] = None

    def compile(self) -> None:
        self.ast = parse_condition(self.condition) if self.condition else None


@dataclass
class FalcoAlert:
    rule: str
    priority: str
    output: str
    tags: List[str]
    time: str
    fields: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {"rule": self.rule, "priority": self.priority, "output": self.output,
                "tags": self.tags, "time": self.time, "fields": self.fields}


class FalcoEngine:
    def __init__(self) -> None:
        self.lists: Dict[str, List[Any]] = {}
        self.macros: Dict[str, str] = {}
        self.rules: Dict[str, FalcoRule] = {}
        self._macro_asts: Dict[str, _Node] = {}

    # -- loading ---------------------------------------------------------
    def load_items(self, items: List[Dict[str, Any]]) -> None:
        for item in items:
            if not isinstance(item, dict):
                continue
            if "list" in item:
                name = str(item["list"])
                values = list(item.get("values", []) or [])
                if item.get("append"):
                    self.lists.setdefault(name, []).extend(values)
                else:
                    self.lists[name] = values
            elif "macro" in item:
                name = str(item["macro"])
                condition = str(item.get("condition", ""))
                if item.get("append") and name in self.macros:
                    self.macros[name] = f"({self.macros[name]}) or ({condition})"
                else:
                    self.macros[name] = condition
                self._macro_asts.pop(name, None)
            elif "rule" in item:
                name = str(item["rule"])
                condition = str(item.get("condition", ""))
                if item.get("append") and name in self.rules:
                    rule = self.rules[name]
                    rule.condition = f"({rule.condition}) or ({condition})"
                    if item.get("output"):
                        rule.output = str(item["output"])
                    rule.compile()
                else:
                    rule = FalcoRule(
                        name=name,
                        condition=condition,
                        output=str(item.get("output", "") or f"{name} triggered"),
                        priority=_normalize_priority(item.get("priority", "INFO")),
                        tags=[str(t) for t in item.get("tags", []) or []],
                    )
                    rule.compile()
                    self.rules[name] = rule

    def load_file(self, path: str | Path) -> None:
        text = Path(path).read_text(encoding="utf-8")
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            try:
                import yaml  # type: ignore
            except ImportError as exc:
                raise FalcoRuleError(f"{path} is YAML but PyYAML is not installed") from exc
            data = yaml.safe_load(text)
        if isinstance(data, dict):
            data = [data]
        self.load_items(list(data or []))

    # -- evaluation --------------------------------------------------------
    def _macro_ast(self, name: str) -> _Node:
        if name not in self._macro_asts:
            if name not in self.macros:
                raise FalcoRuleError(f"unknown macro {name!r}")
            self._macro_asts[name] = parse_condition(self.macros[name])
        return self._macro_asts[name]

    def _eval(self, node: _Node, fields: Dict[str, Any], depth: int = 0) -> bool:
        if depth > 32:
            raise FalcoRuleError("macro recursion too deep")
        if node.kind == "or":
            return self._eval(node.left, fields, depth + 1) or self._eval(node.right, fields, depth + 1)
        if node.kind == "and":
            return self._eval(node.left, fields, depth + 1) and self._eval(node.right, fields, depth + 1)
        if node.kind == "not":
            return not self._eval(node.left, fields, depth + 1)
        if node.kind == "macro":
            return self._eval(self._macro_ast(str(node.value)), fields, depth + 1)
        if node.kind == "field_exists":
            return _field_value(fields, str(node.value)) is not None
        if node.kind == "compare":
            field_name, op, expected = node.value
            if op == "in" and len(expected) == 1 and isinstance(expected[0], str) and expected[0] in self.lists:
                expected = self.lists[expected[0]]
            return _coerce_compare(_field_value(fields, field_name), op, expected)
        raise FalcoRuleError(f"unknown node kind {node.kind}")

    def evaluate(self, fields: Dict[str, Any]) -> List[FalcoAlert]:
        alerts: List[FalcoAlert] = []
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        for rule in self.rules.values():
            if rule.ast is None:
                continue
            try:
                matched = self._eval(rule.ast, fields)
            except FalcoRuleError:
                raise
            if matched:
                alerts.append(FalcoAlert(
                    rule=rule.name, priority=rule.priority,
                    output=_render_output(rule.output, fields),
                    tags=list(rule.tags), time=timestamp, fields=dict(fields),
                ))
        return alerts


def _normalize_priority(value: Any) -> str:
    if isinstance(value, int):
        if 0 <= value < len(PRIORITY_ORDER):
            return PRIORITY_ORDER[value]
        raise FalcoRuleError(f"priority int out of range: {value}")
    text = str(value).upper()
    aliases = {"INFORMATIONAL": "INFO", "INFORM": "INFO", "WARN": "WARNING", "ERR": "ERROR", "CRIT": "CRITICAL"}
    text = aliases.get(text, text)
    if text not in PRIORITY_ORDER:
        raise FalcoRuleError(f"unknown priority {value!r}")
    return text


def _render_output(template: str, fields: Dict[str, Any]) -> str:
    def repl(match: re.Match) -> str:
        value = _field_value(fields, match.group(1))
        return "" if value is None else str(value)

    return re.sub(r"%([A-Za-z0-9_.]+)", repl, template)
