"""Tokenizer, Recursive-Descent Parser, Canonical Formatter, and AST Comparator for PaCER Unified CNL.

Unified PaCER CNL Grammar:
    [RULE <ID>:] IF <bool_expr> THEN SET <field> = <literal>
        (ELSE IF <bool_expr> THEN SET <field> = <literal>)*
        [ELSE SET <field> = <literal>] [.]
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


class CNLParseError(ValueError):
    """Raised when a CNL rule fails lexical or grammatical parsing."""


# ---------------------------------------------------------------------------
# AST Nodes
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FieldRef:
    name: str
    kind: str = "field"


@dataclass(frozen=True)
class Literal:
    value: Any
    kind: str = "literal"


@dataclass(frozen=True)
class ListLiteral:
    items: Tuple[Any, ...]
    kind: str = "list"


@dataclass(frozen=True)
class ArithBinOp:
    op: str  # '+', '-', '*', '/'
    left: Any
    right: Any
    kind: str = "arith"


@dataclass(frozen=True)
class CompareOp:
    op: str  # '==', '!=', '>=', '<=', '>', '<', 'IN'
    left: Any
    right: Any
    kind: str = "compare"


@dataclass(frozen=True)
class NotOp:
    expr: Any
    kind: str = "not"


@dataclass(frozen=True)
class BoolBinOp:
    op: str  # 'AND', 'OR'
    left: Any
    right: Any
    kind: str = "bool_bin"


ExprNode = Any


@dataclass(frozen=True)
class CNLBranch:
    condition: Optional[ExprNode]  # None represents unconditional ELSE branch
    target: str
    value: Any


@dataclass(frozen=True)
class CNLRule:
    rule_id: str
    branches: Tuple[CNLBranch, ...]
    raw_cnl: str = ""

    @property
    def target(self) -> str:
        return self.branches[0].target

    def canonical_cnl(self) -> str:
        parts: List[str] = []
        for idx, br in enumerate(self.branches):
            val_s = format_literal(br.value)
            if idx == 0:
                cond_s = format_expr(br.condition)
                parts.append(f"IF {cond_s} THEN SET {br.target} = {val_s}")
            elif br.condition is not None:
                cond_s = format_expr(br.condition)
                parts.append(f"ELSE IF {cond_s} THEN SET {br.target} = {val_s}")
            else:
                parts.append(f"ELSE SET {br.target} = {val_s}")
        return f"RULE {self.rule_id}: " + " ".join(parts) + "."


# ---------------------------------------------------------------------------
# Tokenizer
# ---------------------------------------------------------------------------

_TOKEN_SPEC = [
    ("NUMBER", r"-?\d+(?:\.\d+)?"),
    ("STRING", r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\""),
    ("OP2", r"==|!=|>=|<="),
    ("OP1", r"[><=+\-*/(),\[\]:.]"),
    ("IDENT", r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*"),
    ("SKIP", r"[ \t\r\n]+"),
    ("MISMATCH", r"."),
]
_TOKEN_RE = re.compile("|".join(f"(?P<{n}>{p})" for n, p in _TOKEN_SPEC))

KEYWORDS = {"RULE", "IF", "THEN", "SET", "ELSE", "AND", "OR", "NOT", "IN", "IS", "TRUE", "FALSE"}


@dataclass(frozen=True)
class Token:
    type: str
    value: str
    pos: int


def tokenize(text: str) -> List[Token]:
    tokens: List[Token] = []
    # Distinguish subtraction '-' from negative numbers cleanly by checking lookbehind
    raw_matches = list(_TOKEN_RE.finditer(text))
    for m in raw_matches:
        kind = m.lastgroup
        val = m.group()
        if kind == "SKIP":
            continue
        if kind == "MISMATCH":
            raise CNLParseError(f"Unexpected character '{val}' at position {m.start()}")
        if kind == "NUMBER" and val.startswith("-") and tokens and tokens[-1].type in {"NUMBER", "IDENT", "STRING", ")"}:
            # Binary minus followed by positive number
            tokens.append(Token("OP1", "-", m.start()))
            tokens.append(Token("NUMBER", val[1:], m.start() + 1))
            continue
        if kind == "IDENT":
            upper = val.upper()
            if upper in KEYWORDS and "." not in val:
                tokens.append(Token(upper, upper, m.start()))
            else:
                tokens.append(Token("IDENT", val, m.start()))
        else:
            tokens.append(Token(kind, val, m.start()))
    return tokens


# ---------------------------------------------------------------------------
# Recursive-Descent Parser
# ---------------------------------------------------------------------------

class _Parser:
    def __init__(self, tokens: List[Token], default_rule_id: str = "RULE-01"):
        self.tokens = tokens
        self.pos = 0
        self.default_rule_id = default_rule_id

    def peek(self, offset: int = 0) -> Optional[Token]:
        idx = self.pos + offset
        return self.tokens[idx] if 0 <= idx < len(self.tokens) else None

    def consume(self, expected_type: Optional[str] = None, expected_val: Optional[str] = None) -> Token:
        tok = self.peek()
        if tok is None:
            raise CNLParseError(f"Unexpected end of CNL rule (expected {expected_type or expected_val})")
        if expected_type and tok.type != expected_type:
            raise CNLParseError(f"Expected {expected_type} but got {tok.type} ('{tok.value}') at pos {tok.pos}")
        if expected_val and tok.value != expected_val:
            raise CNLParseError(f"Expected '{expected_val}' but got '{tok.value}' at pos {tok.pos}")
        self.pos += 1
        return tok

    def match(self, tok_type: str, tok_val: Optional[str] = None) -> bool:
        tok = self.peek()
        if tok is None or tok.type != tok_type:
            return False
        if tok_val is not None and tok.value != tok_val:
            return False
        self.pos += 1
        return True

    def parse_rule(self) -> CNLRule:
        rule_id = self.default_rule_id
        if self.match("RULE"):
            id_tok = self.consume("IDENT")
            # Support hyphenated IDs like RULE STAT-TIER-01:
            rule_id_parts = [id_tok.value]
            while self.peek() and self.peek().type == "OP1" and self.peek().value == "-":
                self.consume("OP1", "-")
                nxt = self.peek()
                if nxt and nxt.type in {"IDENT", "NUMBER"}:
                    rule_id_parts.append("-" + self.consume().value)
                else:
                    raise CNLParseError("Invalid hyphenated rule_id")
            rule_id = "".join(rule_id_parts)
            self.consume("OP1", ":")

        self.consume("IF")
        first_cond = self.parse_or_expr()
        self.consume("THEN")
        target, first_val = self.parse_set_clause()
        branches: List[CNLBranch] = [CNLBranch(condition=first_cond, target=target, value=first_val)]

        while self.match("ELSE"):
            if self.match("IF"):
                cond = self.parse_or_expr()
                self.consume("THEN")
                b_target, b_val = self.parse_set_clause()
                if b_target != target:
                    raise CNLParseError(f"ELSE IF targets '{b_target}', expected '{target}'")
                branches.append(CNLBranch(condition=cond, target=b_target, value=b_val))
            else:
                b_target, b_val = self.parse_set_clause()
                if b_target != target:
                    raise CNLParseError(f"ELSE targets '{b_target}', expected '{target}'")
                branches.append(CNLBranch(condition=None, target=b_target, value=b_val))
                break

        self.match("OP1", ".")
        if self.peek() is not None:
            leftover = self.peek()
            raise CNLParseError(f"Unexpected trailing token '{leftover.value}' at pos {leftover.pos}")
        return CNLRule(rule_id=rule_id, branches=tuple(branches))

    def parse_set_clause(self) -> Tuple[str, Any]:
        self.consume("SET")
        target = self.consume("IDENT").value
        self.consume("OP1", "=")
        val = self.parse_literal_value()
        return target, val

    def parse_or_expr(self) -> ExprNode:
        node = self.parse_and_expr()
        while self.match("OR"):
            rhs = self.parse_and_expr()
            node = BoolBinOp(op="OR", left=node, right=rhs)
        return node

    def parse_and_expr(self) -> ExprNode:
        node = self.parse_not_expr()
        while self.match("AND"):
            rhs = self.parse_not_expr()
            node = BoolBinOp(op="AND", left=node, right=rhs)
        return node

    def parse_not_expr(self) -> ExprNode:
        if self.match("NOT"):
            return NotOp(expr=self.parse_not_expr())
        return self.parse_primary_bool()

    def parse_primary_bool(self) -> ExprNode:
        if self.peek() and self.peek().type == "OP1" and self.peek().value == "(":
            # Look ahead to determine whether parenthesized expr is boolean or arithmetic
            saved = self.pos
            self.consume("OP1", "(")
            try:
                inner = self.parse_or_expr()
                self.consume("OP1", ")")
                # If immediately followed by arithmetic or comparison operator, backtrack and parse comparison
                nxt = self.peek()
                if nxt and (
                    nxt.type in {"OP2", "IN", "IS"}
                    or (nxt.type == "OP1" and nxt.value in {"=", ">", "<", "+", "-", "*", "/"})
                ):
                    self.pos = saved
                else:
                    return inner
            except CNLParseError:
                self.pos = saved

        lhs = self.parse_arith_expr()
        nxt = self.peek()
        if nxt and nxt.type == "IN":
            self.consume("IN")
            lst = self.parse_list_literal()
            return CompareOp(op="IN", left=lhs, right=lst)
        if nxt and (nxt.type == "OP2" or nxt.type == "IS" or (nxt.type == "OP1" and nxt.value in {"=", ">", "<"})):
            op_tok = self.consume()
            op = "==" if op_tok.value in {"=", "IS"} else op_tok.value
            rhs = self.parse_arith_expr()
            return CompareOp(op=op, left=lhs, right=rhs)

        # Bare boolean field shorthand: e.g., "IF mfa_authenticated"
        if isinstance(lhs, FieldRef):
            return CompareOp(op="==", left=lhs, right=Literal(True))
        raise CNLParseError(f"Expected comparison operator after expression near pos {nxt.pos if nxt else 'EOF'}")

    def parse_arith_expr(self) -> ExprNode:
        node = self.parse_term()
        while self.peek() and self.peek().type == "OP1" and self.peek().value in {"+", "-"}:
            op = self.consume().value
            rhs = self.parse_term()
            node = ArithBinOp(op=op, left=node, right=rhs)
        return node

    def parse_term(self) -> ExprNode:
        node = self.parse_factor()
        while self.peek() and self.peek().type == "OP1" and self.peek().value in {"*", "/"}:
            op = self.consume().value
            rhs = self.parse_factor()
            node = ArithBinOp(op=op, left=node, right=rhs)
        return node

    def parse_factor(self) -> ExprNode:
        tok = self.peek()
        if tok is None:
            raise CNLParseError("Unexpected end of expression")
        if tok.type == "OP1" and tok.value == "(":
            self.consume("OP1", "(")
            inner = self.parse_arith_expr()
            self.consume("OP1", ")")
            return inner
        if tok.type == "NUMBER":
            self.consume()
            return Literal(_parse_number(tok.value))
        if tok.type == "STRING":
            self.consume()
            return Literal(_unquote(tok.value))
        if tok.type in {"TRUE", "FALSE"}:
            self.consume()
            return Literal(tok.type == "TRUE")
        if tok.type == "IDENT":
            self.consume()
            return FieldRef(name=tok.value)
        raise CNLParseError(f"Unexpected token '{tok.value}' in expression at pos {tok.pos}")

    def parse_literal_value(self) -> Any:
        tok = self.peek()
        if tok is None:
            raise CNLParseError("Expected literal value after '='")
        if tok.type == "NUMBER":
            self.consume()
            return _parse_number(tok.value)
        if tok.type == "STRING":
            self.consume()
            return _unquote(tok.value)
        if tok.type in {"TRUE", "FALSE"}:
            self.consume()
            return tok.type == "TRUE"
        if tok.type == "OP1" and tok.value == "[":
            return list(self.parse_list_literal().items)
        raise CNLParseError(f"Expected literal value, got '{tok.value}' at pos {tok.pos}")

    def parse_list_literal(self) -> ListLiteral:
        self.consume("OP1", "[")
        items: List[Any] = []
        if not (self.peek() and self.peek().type == "OP1" and self.peek().value == "]"):
            items.append(self.parse_scalar_literal())
            while self.match("OP1", ","):
                items.append(self.parse_scalar_literal())
        self.consume("OP1", "]")
        return ListLiteral(items=tuple(items))

    def parse_scalar_literal(self) -> Any:
        tok = self.peek()
        if tok is None:
            raise CNLParseError("Unexpected end inside list literal")
        if tok.type == "NUMBER":
            self.consume()
            return _parse_number(tok.value)
        if tok.type == "STRING":
            self.consume()
            return _unquote(tok.value)
        if tok.type in {"TRUE", "FALSE"}:
            self.consume()
            return tok.type == "TRUE"
        raise CNLParseError(f"Expected scalar in list literal, got '{tok.value}'")


def _parse_number(s: str) -> Any:
    return float(s) if "." in s else int(s)


def _unquote(s: str) -> str:
    if s.startswith("'") and s.endswith("'"):
        return s[1:-1].replace("\\'", "'")
    return json.loads(s)


def format_literal(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    if isinstance(val, str):
        escaped = val.replace("'", "\\'")
        return f"'{escaped}'"
    if isinstance(val, (list, tuple)):
        return "[" + ", ".join(format_literal(v) for v in val) + "]"
    return str(val)


def format_expr(node: Any) -> str:
    if isinstance(node, FieldRef):
        return node.name
    if isinstance(node, Literal):
        return format_literal(node.value)
    if isinstance(node, ListLiteral):
        return "[" + ", ".join(format_literal(v) for v in node.items) + "]"
    if isinstance(node, ArithBinOp):
        return f"{format_expr(node.left)} {node.op} {format_expr(node.right)}"
    if isinstance(node, CompareOp):
        return f"{format_expr(node.left)} {node.op} {format_expr(node.right)}"
    if isinstance(node, NotOp):
        return f"NOT ({format_expr(node.expr)})" if isinstance(node.expr, BoolBinOp) else f"NOT {format_expr(node.expr)}"
    if isinstance(node, BoolBinOp):
        l = f"({format_expr(node.left)})" if isinstance(node.left, BoolBinOp) and node.left.op != node.op else format_expr(node.left)
        r = f"({format_expr(node.right)})" if isinstance(node.right, BoolBinOp) and node.right.op != node.op else format_expr(node.right)
        return f"{l} {node.op} {r}"
    return str(node)


# ---------------------------------------------------------------------------
# Public API & Canonical Equivalence Comparison
# ---------------------------------------------------------------------------

def parse_single_rule(cnl_text: str, default_rule_id: str = "RULE-01") -> CNLRule:
    tokens = tokenize(cnl_text)
    if not tokens:
        raise CNLParseError("Empty CNL rule")
    rule = _Parser(tokens, default_rule_id=default_rule_id).parse_rule()
    return CNLRule(rule_id=rule.rule_id, branches=rule.branches, raw_cnl=cnl_text.strip())


def parse_cnl_rules(cnl_lines_or_text: str | List[str]) -> List[CNLRule]:
    if isinstance(cnl_lines_or_text, str):
        # Support multiple semicolon-separated or newline-separated rules
        lines = [ln.strip() for ln in cnl_lines_or_text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    else:
        lines = [ln.strip() for ln in cnl_lines_or_text if ln.strip()]
    return [parse_single_rule(ln, default_rule_id=f"RULE-{i+1:02d}") for i, ln in enumerate(lines)]


def _normalize_value(val: Any) -> Any:
    if isinstance(val, bool):
        return ("bool", val)
    if isinstance(val, (int, float)):
        return ("num", float(val))
    if isinstance(val, (list, tuple)):
        return tuple(_normalize_value(x) for x in val)
    return ("str", str(val))


def _dnf_sets(node: Any) -> List[List[Any]]:
    """Expand any boolean AST into Disjunctive Normal Form for exact equivalence checking."""
    if isinstance(node, BoolBinOp) and node.op == "AND":
        ls = _dnf_sets(node.left)
        rs = _dnf_sets(node.right)
        return [l + r for l in ls for r in rs]
    if isinstance(node, BoolBinOp) and node.op == "OR":
        return _dnf_sets(node.left) + _dnf_sets(node.right)
    if isinstance(node, NotOp):
        inner = node.expr
        if isinstance(inner, BoolBinOp) and inner.op == "AND":
            return _dnf_sets(NotOp(inner.left)) + _dnf_sets(NotOp(inner.right))
        if isinstance(inner, BoolBinOp) and inner.op == "OR":
            return _dnf_sets(BoolBinOp("AND", NotOp(inner.left), NotOp(inner.right)))
        if isinstance(inner, NotOp):
            return _dnf_sets(inner.expr)
        return [[node]]
    return [[node]]


def _normalize_atom(node: Any) -> Any:
    """Normalize an atomic comparison or literal AST node."""
    if node is None:
        return None
    if isinstance(node, FieldRef):
        return ("field", node.name)
    if isinstance(node, Literal):
        return ("lit", _normalize_value(node.value))
    if isinstance(node, ListLiteral):
        return ("list", tuple(sorted((_normalize_value(x) for x in node.items), key=str)))
    if isinstance(node, ArithBinOp):
        l_n, r_n = _normalize_atom(node.left), _normalize_atom(node.right)
        if node.op in {"+", "*"}:
            return ("arith", node.op, tuple(sorted([l_n, r_n], key=str)))
        return ("arith", node.op, l_n, r_n)
    if isinstance(node, CompareOp):
        l_n, r_n = _normalize_atom(node.left), _normalize_atom(node.right)
        if node.op in {"==", "!="}:
            return ("cmp", node.op, tuple(sorted([l_n, r_n], key=str)))
        flip = {">": "<", "<": ">", ">=": "<=", "<=": ">="}
        if node.op in flip and isinstance(node.left, Literal) and not isinstance(node.right, Literal):
            return ("cmp", flip[node.op], r_n, l_n)
        return ("cmp", node.op, l_n, r_n)
    if isinstance(node, NotOp):
        return ("not", _normalize_atom(node.expr))
    return str(node)


def normalize_expr(node: Any) -> Any:
    """Normalize AST expression into canonical sorted DNF for algebraic equivalence checks."""
    if node is None:
        return None
    if not isinstance(node, (BoolBinOp, NotOp)):
        return _normalize_atom(node)
    disjuncts = []
    for clause in _dnf_sets(node):
        norm_atoms = tuple(sorted({_normalize_atom(a) for a in clause}, key=str))
        disjuncts.append(norm_atoms)
    if len(disjuncts) == 1 and len(disjuncts[0]) == 1:
        return disjuncts[0][0]
    return ("dnf", tuple(sorted(set(disjuncts), key=str)))


def rules_semantically_equal(r1: CNLRule, r2: CNLRule) -> Tuple[bool, Optional[str]]:
    """Compare two CNLRule ASTs structurally up to commutativity and numeric int/float equivalence."""
    if r1.target != r2.target:
        return False, f"Target mismatch: '{r1.target}' vs '{r2.target}'"
    if len(r1.branches) != len(r2.branches):
        return False, f"Branch count mismatch for '{r1.target}': {len(r1.branches)} vs {len(r2.branches)}"
    for i, (b1, b2) in enumerate(zip(r1.branches, r2.branches)):
        if _normalize_value(b1.value) != _normalize_value(b2.value):
            return False, f"Branch {i} value mismatch for '{r1.target}': {b1.value!r} vs {b2.value!r}"
        n1 = normalize_expr(b1.condition)
        n2 = normalize_expr(b2.condition)
        if n1 != n2:
            return False, f"Branch {i} condition mismatch for '{r1.target}': {format_expr(b1.condition)} vs {format_expr(b2.condition)}"
    return True, None


def rego_equal(a: Any, b: Any) -> bool:
    """Match JSON/OPA equality where bool != int even though Python has bool subclassing int."""
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return float(a) == float(b)
    return a == b


def eval_cnl_value(node: Any, env: Dict[str, Any]) -> Any:
    """Evaluate a CNL value expression (Literal, FieldRef, ListLiteral, ArithBinOp) in Python."""
    if isinstance(node, Literal):
        return node.value
    if isinstance(node, FieldRef):
        return env.get(node.name)
    if isinstance(node, ListLiteral):
        return [eval_cnl_value(it, env) for it in node.items]
    if isinstance(node, ArithBinOp):
        lv = eval_cnl_value(node.left, env)
        rv = eval_cnl_value(node.right, env)
        if lv is None or rv is None:
            return None
        if node.op == "+":
            return lv + rv
        if node.op == "-":
            return lv - rv
        if node.op == "*":
            return lv * rv
        if node.op == "/":
            return lv / rv if rv != 0 else 0
    return node


def eval_cnl_expr(node: Any, env: Dict[str, Any]) -> bool:
    """Evaluate a CNL boolean AST node directly against an input/decision environment."""
    if isinstance(node, BoolBinOp):
        if node.op == "AND":
            return bool(eval_cnl_expr(node.left, env) and eval_cnl_expr(node.right, env))
        if node.op == "OR":
            return bool(eval_cnl_expr(node.left, env) or eval_cnl_expr(node.right, env))
        raise ValueError(f"Unsupported BoolBinOp '{node.op}'")

    if isinstance(node, NotOp):
        return not eval_cnl_expr(node.expr, env)

    if isinstance(node, CompareOp):
        lv = eval_cnl_value(node.left, env)
        rv = eval_cnl_value(node.right, env)
        if node.op == "==":
            return rego_equal(lv, rv)
        if node.op == "!=":
            return not rego_equal(lv, rv)
        if node.op == "IN":
            items = rv if isinstance(rv, list) else []
            return any(rego_equal(lv, x) for x in items)
        if lv is None or rv is None:
            return False
        if node.op == ">":
            return lv > rv
        if node.op == ">=":
            return lv >= rv
        if node.op == "<":
            return lv < rv
        if node.op == "<=":
            return lv <= rv
        raise ValueError(f"Unsupported CompareOp '{node.op}'")

    if isinstance(node, FieldRef):
        return bool(env.get(node.name) is True)
    if isinstance(node, Literal):
        return bool(node.value)
    return bool(node)


def _split_and_clauses(node: Any) -> List[Any]:
    """Flatten top-level AND conjunctions into an ordered list of sub-expressions."""
    if isinstance(node, BoolBinOp) and node.op == "AND":
        return _split_and_clauses(node.left) + _split_and_clauses(node.right)
    return [node]


def _collect_ordered_field_refs(node: Any, seen: Optional[List[str]] = None) -> List[str]:
    """Collect FieldRef names referenced in an AST expression in left-to-right order."""
    out = seen if seen is not None else []
    if isinstance(node, FieldRef):
        if node.name not in out:
            out.append(node.name)
    elif isinstance(node, (BoolBinOp, CompareOp, ArithBinOp)):
        _collect_ordered_field_refs(node.left, out)
        _collect_ordered_field_refs(node.right, out)
    elif isinstance(node, NotOp):
        _collect_ordered_field_refs(node.expr, out)
    return out


def _annotate_with_actuals(expr_text: str, node: Any, env: Dict[str, Any]) -> str:
    refs = [fn for fn in _collect_ordered_field_refs(node) if fn in env]
    if not refs:
        return expr_text
    pairs = ", ".join(f"{fn}={format_literal(env[fn])}" for fn in refs)
    return f"{expr_text} [actual: {pairs}]"


def explain_failed_expr(node: Any, env: Dict[str, Any]) -> str:
    """Identify only the failing AND conjunct(s) inside a condition that evaluated to False."""
    conjuncts = _split_and_clauses(node)
    failed = [c for c in conjuncts if not eval_cnl_expr(c, env)]
    if not failed:
        return _annotate_with_actuals(format_expr(node), node, env)
    parts = [_annotate_with_actuals(format_expr(c), c, env) for c in failed]
    return " AND ".join(parts)


def matched_branch_for_rule(rule: CNLRule, env: Dict[str, Any]) -> Tuple[int, str, str, Any]:
    """Return (branch_index, readable_condition, target_field, branch_value) for the first matching branch."""
    for idx, br in enumerate(rule.branches):
        if br.condition is None:
            if idx > 0:
                prior = [explain_failed_expr(b.condition, env) for b in rule.branches[:idx] if b.condition is not None]
                cond_label = f"ELSE — failed: {' | '.join(prior)}" if prior else "ELSE (fallback)"
            else:
                cond_label = "DEFAULT"
            return idx, cond_label, br.target, br.value
        if eval_cnl_expr(br.condition, env):
            return idx, _annotate_with_actuals(format_expr(br.condition), br.condition, env), br.target, br.value
    return -1, "DEFAULT (no branch matched)", rule.target, None


# ---------------------------------------------------------------------------
# Read-Only Deterministic AST-to-English Surface Renderer
# ---------------------------------------------------------------------------

_ACRONYM_TOKENS = {"sla", "def", "src", "md", "kyc", "usd", "api", "id", "reb", "asc", "gpc", "sac", "ossd"}
_PREDICATE_SUFFIXES = (
    "permitted",
    "compliant",
    "timely",
    "eligible",
    "required",
    "applicable",
    "provided",
    "requested",
    "allowed",
    "waived",
    "verified",
)
_ENGLISH_COMPARE_OPS = {
    "==": "is",
    "!=": "is not",
    ">=": "is at least",
    "<=": "is at most",
    ">": "exceeds",
    "<": "is less than",
}
_ENGLISH_ARITH_OPS = {
    "+": "plus",
    "-": "minus",
    "*": "times",
    "/": "divided by",
}


def _build_ontology_meta_map(ontology: Any) -> Dict[str, Dict[str, Any]]:
    meta: Dict[str, Dict[str, Any]] = {}
    if ontology is None:
        return meta
    for group in (getattr(ontology, "input_fields", None) or [], getattr(ontology, "decision_fields", None) or []):
        for f in group:
            fname = getattr(f, "name", None)
            if fname:
                meta[fname] = {"unit": getattr(f, "unit", None), "type": getattr(f, "type", None)}
    return meta


def _humanize_field_name(name: str, field_meta: Optional[Dict[str, Any]] = None) -> str:
    raw = name
    unit_suffix = ""
    if raw.endswith("_pct"):
        raw = raw[:-4]
        unit_suffix = " (%)"
    elif raw.endswith("_business_days"):
        raw = raw[:-14]
        unit_suffix = " (business days)"
    elif raw.endswith("_months"):
        raw = raw[:-7]
        unit_suffix = " (months)"
    elif raw.endswith("_hours"):
        raw = raw[:-6]
        unit_suffix = " (hours)"
    elif field_meta and field_meta.get("unit"):
        u = str(field_meta["unit"]).replace("_", " ")
        unit_suffix = f" ({u})"

    words = [tok.upper() if tok.lower() in _ACRONYM_TOKENS else tok for tok in raw.split("_") if tok]
    return " ".join(words) + unit_suffix


def _join_english_or_list(items: List[str]) -> str:
    if not items:
        return "nothing"
    if len(items) == 1:
        return items[0]
    if len(items) == 2:
        return f"{items[0]} or {items[1]}"
    return ", ".join(items[:-1]) + f", or {items[-1]}"


def _format_english_predicate(field_name: str, truthy: bool, meta_map: Dict[str, Dict[str, Any]]) -> str:
    parts = [p for p in field_name.split("_") if p]
    if len(parts) >= 2 and parts[-1] in _PREDICATE_SUFFIXES:
        subj = _humanize_field_name("_".join(parts[:-1]), meta_map.get(field_name))
        verb = "is" if truthy else "is not"
        return f"{subj} {verb} {parts[-1]}"
    label = _humanize_field_name(field_name, meta_map.get(field_name))
    return f"{label} is {'true' if truthy else 'false'}"


def format_english_expr(node: Any, meta_map: Optional[Dict[str, Dict[str, Any]]] = None) -> str:
    """Render a CNL AST boolean/value expression into readable plain English."""
    mmap = meta_map or {}
    if isinstance(node, FieldRef):
        return _humanize_field_name(node.name, mmap.get(node.name))
    if isinstance(node, Literal):
        return format_literal(node.value)
    if isinstance(node, ListLiteral):
        return _join_english_or_list([
            format_english_expr(it, mmap) if hasattr(it, "kind") else format_literal(it)
            for it in node.items
        ])
    if isinstance(node, ArithBinOp):
        op_txt = _ENGLISH_ARITH_OPS.get(node.op, node.op)
        return f"{format_english_expr(node.left, mmap)} {op_txt} {format_english_expr(node.right, mmap)}"
    if isinstance(node, CompareOp):
        if (
            node.op in {"==", "!="}
            and isinstance(node.left, FieldRef)
            and isinstance(node.right, Literal)
            and isinstance(node.right.value, bool)
        ):
            truthy = node.right.value if node.op == "==" else (not node.right.value)
            return _format_english_predicate(node.left.name, truthy, mmap)
        left_s = format_english_expr(node.left, mmap)
        if node.op == "IN":
            right_s = format_english_expr(node.right, mmap)
            return f"{left_s} is one of {right_s}"
        right_s = format_english_expr(node.right, mmap)
        op_txt = _ENGLISH_COMPARE_OPS.get(node.op, node.op)
        return f"{left_s} {op_txt} {right_s}"
    if isinstance(node, NotOp):
        inner = format_english_expr(node.expr, mmap)
        return f"it is not the case that ({inner})" if isinstance(node.expr, BoolBinOp) else f"not ({inner})"
    if isinstance(node, BoolBinOp):
        l_s = format_english_expr(node.left, mmap)
        r_s = format_english_expr(node.right, mmap)
        if isinstance(node.left, BoolBinOp) and node.left.op != node.op:
            l_s = f"({l_s})"
        if isinstance(node.right, BoolBinOp) and node.right.op != node.op:
            r_s = f"({r_s})"
        joiner = " and " if node.op == "AND" else " or "
        return f"{l_s}{joiner}{r_s}"
    return str(node)


def _format_english_assignment(target: str, value: Any, meta_map: Dict[str, Dict[str, Any]]) -> str:
    if isinstance(value, bool):
        return _format_english_predicate(target, value, meta_map)
    return f"{_humanize_field_name(target, meta_map.get(target))} is {format_literal(value)}"


def rule_to_english(rule: CNLRule, ontology: Any = None) -> str:
    """Deterministically render a CNLRule AST into a human-readable plain-English statement."""
    mmap = _build_ontology_meta_map(ontology)
    branches = rule.branches
    if not branches:
        return f"Rule {rule.rule_id}: (empty rule)."
    if len(branches) == 1 and branches[0].condition is not None:
        cond = format_english_expr(branches[0].condition, mmap)
        act = _format_english_assignment(branches[0].target, branches[0].value, mmap)
        return f"Rule {rule.rule_id}: When {cond}, {act}."
    if len(branches) == 2 and branches[0].condition is not None and branches[1].condition is None:
        cond1 = format_english_expr(branches[0].condition, mmap)
        act1 = _format_english_assignment(branches[0].target, branches[0].value, mmap)
        act2 = _format_english_assignment(branches[1].target, branches[1].value, mmap)
        return f"Rule {rule.rule_id}: When {cond1}, {act1}; otherwise, {act2}."

    lines = [f"Rule {rule.rule_id}:"]
    for idx, br in enumerate(branches):
        act = _format_english_assignment(br.target, br.value, mmap)
        if br.condition is None:
            lines.append(f"  - Otherwise, {act}.")
        else:
            kw = "If" if idx == 0 else "Else if"
            cond = format_english_expr(br.condition, mmap)
            lines.append(f"  - {kw} {cond}, then {act}.")
    return "\n".join(lines)


def rules_to_english(rules: List[CNLRule], ontology: Any = None) -> List[str]:
    """Render a list of CNLRule ASTs into plain-English statements."""
    return [rule_to_english(r, ontology) for r in rules]


