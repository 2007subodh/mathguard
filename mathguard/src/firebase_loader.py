"""Firebase Cloud Firestore & Storage Security Rules Loader and AST Compiler for MathGuard.

Parses Firestore and Storage Security Rules (.rules files), including nested match paths,
wildcards, helper functions with balanced braces, ternary expressions, map indexing,
and operation expansions (read -> get/list, write -> create/update/delete).
Compiles rules and diff/affectedKeys immutability constraints to Z3 symbolic formulas,
builds a Cross-Resource Trust Graph, and verifies safety against invariants.
"""

from dataclasses import dataclass, field
import logging
import os
import re
import time
from typing import Any, Dict, List, Optional, Set, Tuple

import z3
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .verifier import VariableAssignment, VerificationResult


console = Console()
_fb_logger = logging.getLogger("mathguard.firebase")

OPERATION_EXPANSIONS = {
    "read": ["get", "list"],
    "get": ["get"],
    "list": ["list"],
    "write": ["create", "update", "delete"],
    "create": ["create"],
    "update": ["update"],
    "delete": ["delete"],
}

MONITORED_SECURITY_FIELDS = {
    "isAdmin",
    "is_admin",
    "isSuperAdmin",
    "issuperadmin",
    "is_super_admin",
    "role",
    "roles",
    "permissions",
    "admin",
    "balance",
    "wallet",
    "credits",
    "coins",
    "userId",
    "user_id",
    "authorId",
    "author_id",
    "creatorId",
    "creator_id",
    "ownerId",
    "owner_id",
    "senderId",
    "sender_id",
}


class FirestoreUnsupportedSyntaxError(Exception):
    """Raised when a Firestore Rules AST construct cannot be compiled to Z3."""


# ---------------------------------------------------------------------------
# AST Node Definitions
# ---------------------------------------------------------------------------

class ExprNode:
    """Base class for Firestore expression AST nodes."""
    pass


@dataclass
class LiteralNode(ExprNode):
    val: Any
    sort: str  # "Bool", "Int", "String", "Null", "Path"

    def __repr__(self) -> str:
        return f"Lit({self.val}:{self.sort})"


@dataclass
class VarNode(ExprNode):
    name: str

    def __repr__(self) -> str:
        return f"Var({self.name})"


@dataclass
class MemberNode(ExprNode):
    obj: ExprNode
    field: str

    def full_name(self) -> str:
        if isinstance(self.obj, MemberNode):
            return f"{self.obj.full_name()}.{self.field}"
        elif isinstance(self.obj, VarNode):
            return f"{self.obj.name}.{self.field}"
        return f"{self.obj}.{self.field}"

    def __repr__(self) -> str:
        return f"Member({self.full_name()})"


@dataclass
class MethodCallNode(ExprNode):
    obj: ExprNode
    method_name: str
    args: List[ExprNode]

    def __repr__(self) -> str:
        return f"Method({self.obj}.{self.method_name}({self.args}))"


@dataclass
class IndexNode(ExprNode):
    obj: ExprNode
    key: ExprNode

    def __repr__(self) -> str:
        return f"Index({self.obj}[{self.key}])"


@dataclass
class TernaryNode(ExprNode):
    cond: ExprNode
    true_expr: ExprNode
    false_expr: ExprNode

    def __repr__(self) -> str:
        return f"Ternary({self.cond} ? {self.true_expr} : {self.false_expr})"


@dataclass
class UnaryOpNode(ExprNode):
    op: str  # "!", "-"
    expr: ExprNode

    def __repr__(self) -> str:
        return f"Unary({self.op} {self.expr})"


@dataclass
class BinaryOpNode(ExprNode):
    op: str  # "&&", "||", "==", "!=", "<", "<=", ">", ">=", "+", "-", "*", "/", "in"
    left: ExprNode
    right: ExprNode

    def __repr__(self) -> str:
        return f"Bin({self.left} {self.op} {self.right})"


@dataclass
class ListNode(ExprNode):
    elements: List[ExprNode]

    def __repr__(self) -> str:
        return f"List({self.elements})"


@dataclass
class MapNode(ExprNode):
    entries: List[Tuple[ExprNode, ExprNode]]

    def __repr__(self) -> str:
        return f"Map({self.entries})"


@dataclass
class CallNode(ExprNode):
    func_name: str
    args: List[ExprNode]

    def __repr__(self) -> str:
        return f"Call({self.func_name}, {self.args})"


@dataclass
class TypeCheckNode(ExprNode):
    expr: ExprNode
    target_type: str  # "list", "map", "string", "int", "bool", "number", "timestamp", ...

    def __repr__(self) -> str:
        return f"TypeCheck({self.expr} is {self.target_type})"


def expr_to_firestore_str(node: ExprNode) -> str:
    """Renders an ExprNode AST cleanly back to valid Firestore Rules expression text."""
    if isinstance(node, LiteralNode):
        if node.sort == "Bool":
            return "true" if node.val else "false"
        if node.sort == "Null":
            return "null"
        if node.sort == "String":
            escaped = str(node.val).replace("'", "\\'")
            return f"'{escaped}'"
        return str(node.val)
    if isinstance(node, VarNode):
        return node.name
    if isinstance(node, MemberNode):
        return f"{expr_to_firestore_str(node.obj)}.{node.field}"
    if isinstance(node, MethodCallNode):
        args_s = ", ".join(expr_to_firestore_str(a) for a in node.args)
        return f"{expr_to_firestore_str(node.obj)}.{node.method_name}({args_s})"
    if isinstance(node, IndexNode):
        return f"{expr_to_firestore_str(node.obj)}[{expr_to_firestore_str(node.key)}]"
    if isinstance(node, TernaryNode):
        return f"({expr_to_firestore_str(node.cond)} ? {expr_to_firestore_str(node.true_expr)} : {expr_to_firestore_str(node.false_expr)})"
    if isinstance(node, UnaryOpNode):
        return f"{node.op}({expr_to_firestore_str(node.expr)})"
    if isinstance(node, BinaryOpNode):
        return f"({expr_to_firestore_str(node.left)} {node.op} {expr_to_firestore_str(node.right)})"
    if isinstance(node, TypeCheckNode):
        return f"({expr_to_firestore_str(node.expr)} is {node.target_type})"
    if isinstance(node, ListNode):
        return "[" + ", ".join(expr_to_firestore_str(e) for e in node.elements) + "]"
    if isinstance(node, MapNode):
        return "{" + ", ".join(f"{expr_to_firestore_str(k)}: {expr_to_firestore_str(v)}" for k, v in node.entries) + "}"
    if isinstance(node, CallNode):
        args_s = ", ".join(expr_to_firestore_str(a) for a in node.args)
        return f"{node.func_name}({args_s})"
    return str(node)


# ---------------------------------------------------------------------------
# Tokenizer & Expression Parser
# ---------------------------------------------------------------------------

def strip_rules_comments(text: str) -> str:
    """Strips // line comments and /* ... */ block comments outside quotes cleanly."""
    out: List[str] = []
    i = 0
    n = len(text)
    in_quote: Optional[str] = None
    while i < n:
        c = text[i]
        if in_quote:
            out.append(c)
            if c == "\\" and i + 1 < n:
                i += 1
                out.append(text[i])
            elif c == in_quote:
                in_quote = None
            i += 1
            continue
        if c in ("'", '"'):
            in_quote = c
            out.append(c)
            i += 1
            continue
        if text[i : i + 2] == "/*":
            end = text.find("*/", i + 2)
            if end == -1:
                break
            out.append(" ")
            i = end + 2
            continue
        if text[i : i + 2] == "//":
            end = text.find("\n", i + 2)
            if end == -1:
                break
            out.append("\n")
            i = end + 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def tokenize_expr(text: str) -> List[Tuple[str, Any]]:
    """Tokenizes a Firestore boolean/arithmetic expression."""
    tokens = []
    i = 0
    n = len(text)
    while i < n:
        if text[i].isspace():
            i += 1
            continue

        # String literals (checked before comments so 'https://...' works cleanly)
        if text[i] in ("'", '"'):
            quote = text[i]
            j = i + 1
            val = ""
            while j < n and text[j] != quote:
                if text[j] == "\\" and j + 1 < n:
                    j += 1
                    val += text[j]
                else:
                    val += text[j]
                j += 1
            if j >= n:
                raise SyntaxError("Unterminated string literal in Firestore expression")
            tokens.append(("STRING", val))
            i = j + 1
            continue

        # Comments outside strings
        if text[i : i + 2] == "//":
            nl = text.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue
        if text[i : i + 2] == "/*":
            end_c = text.find("*/", i + 2)
            if end_c == -1:
                raise SyntaxError("Unterminated block comment in Firestore expression")
            i = end_c + 2
            continue

        # Two-character operators
        if text[i : i + 2] in ("&&", "||", "==", "!=", "<=", ">="):
            tokens.append((text[i : i + 2], text[i : i + 2]))
            i += 2
            continue

        # Path literal starting with '/' in an operand position
        if text[i] == "/" and (
            not tokens or tokens[-1][1] in ("(", ",", "=", "==", "!=", ":", "in", "is", "?", "&&", "||", "!")
        ):
            j = i
            depth = 0
            while j < n:
                if text[j] == "(":
                    depth += 1
                elif text[j] == ")":
                    if depth == 0:
                        break
                    depth -= 1
                elif text[j] in (",", ";", "?", ":", "&", "|") and depth == 0:
                    break
                elif text[j].isspace() and depth == 0:
                    break
                j += 1
            tokens.append(("PATH", text[i:j].strip()))
            i = j
            continue

        # Single-character operators & punctuation
        if text[i] in ("<", ">", "!", "+", "-", "*", "/", "(", ")", "[", "]", "{", "}", ",", ";", ":", ".", "?"):
            tokens.append((text[i], text[i]))
            i += 1
            continue

        # Numeric literals (Int or Float)
        m_num = re.match(r"^\d+(?:\.\d+)?", text[i:])
        if m_num:
            raw_num = m_num.group(0)
            if "." in raw_num:
                fval = float(raw_num)
                if fval.is_integer():
                    tokens.append(("NUMBER", int(fval)))
                else:
                    tokens.append(("FLOAT", fval))
            else:
                tokens.append(("NUMBER", int(raw_num)))
            i += len(raw_num)
            continue

        # Identifiers
        m_id = re.match(r"^[a-zA-Z_][a-zA-Z0-9_]*", text[i:])
        if m_id:
            tokens.append(("IDENT", m_id.group(0)))
            i += len(m_id.group(0))
            continue

        raise SyntaxError(f"Unsupported character '{text[i]}' in Firestore expression")
    return tokens


class ExprParser:
    """Recursive-descent parser for Firestore Security Rules expressions with ternary, indexing, and type checks."""

    def __init__(self, tokens: List[Tuple[str, Any]]):
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> Tuple[Optional[str], Optional[Any]]:
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return (None, None)

    def consume(self, expected: Optional[str] = None) -> Tuple[str, Any]:
        tok = self.peek()
        if expected is not None:
            if tok[0] != expected and tok[1] != expected:
                raise SyntaxError(f"Expected {expected}, got {tok}")
        if tok[0] is None:
            raise SyntaxError("Unexpected end of Firestore expression")
        self.pos += 1
        return tok

    def parse(self) -> ExprNode:
        node = self.parse_ternary()
        if self.pos < len(self.tokens):
            raise SyntaxError(f"Unexpected trailing token in expression: {self.peek()}")
        return node

    def parse_ternary(self) -> ExprNode:
        node = self.parse_or()
        if self.peek()[1] == "?":
            self.consume("?")
            true_expr = self.parse_ternary()
            self.consume(":")
            false_expr = self.parse_ternary()
            return TernaryNode(node, true_expr, false_expr)
        return node

    def parse_or(self) -> ExprNode:
        node = self.parse_and()
        while self.peek()[1] == "||":
            self.consume("||")
            right = self.parse_and()
            node = BinaryOpNode("||", node, right)
        return node

    def parse_and(self) -> ExprNode:
        node = self.parse_comp()
        while self.peek()[1] == "&&":
            self.consume("&&")
            right = self.parse_comp()
            node = BinaryOpNode("&&", node, right)
        return node

    def parse_comp(self) -> ExprNode:
        node = self.parse_arith()
        while self.peek()[1] in ("==", "!=", "<", "<=", ">", ">=", "in", "is"):
            op = self.consume()[1]
            if op == "is":
                type_tok = self.consume("IDENT")
                node = TypeCheckNode(node, type_tok[1].lower())
            else:
                right = self.parse_arith()
                node = BinaryOpNode(op, node, right)
        return node

    def parse_arith(self) -> ExprNode:
        node = self.parse_term()
        while self.peek()[1] in ("+", "-"):
            op = self.consume()[1]
            right = self.parse_term()
            node = BinaryOpNode(op, node, right)
        return node

    def parse_term(self) -> ExprNode:
        node = self.parse_unary()
        while self.peek()[1] in ("*", "/"):
            op = self.consume()[1]
            right = self.parse_unary()
            node = BinaryOpNode(op, node, right)
        return node

    def parse_unary(self) -> ExprNode:
        if self.peek()[1] in ("!", "-"):
            op = self.consume()[1]
            operand = self.parse_unary()
            return UnaryOpNode(op, operand)
        return self.parse_postfix()

    def parse_postfix(self) -> ExprNode:
        node = self.parse_primary()
        while True:
            tok = self.peek()
            if tok[1] == ".":
                self.consume(".")
                ident = self.consume("IDENT")[1]
                if self.peek()[1] == "(":
                    self.consume("(")
                    args = self.parse_args()
                    self.consume(")")
                    node = MethodCallNode(node, ident, args)
                else:
                    node = MemberNode(node, ident)
            elif tok[1] == "(":
                # Function call
                self.consume("(")
                args = self.parse_args()
                self.consume(")")
                if isinstance(node, VarNode):
                    node = CallNode(node.name, args)
                elif isinstance(node, MemberNode):
                    node = CallNode(node.full_name(), args)
                else:
                    node = CallNode(str(node), args)
            elif tok[1] == "[":
                # Map/list indexing (`node[key]`) or list slice (`node[start:end]`)
                self.consume("[")
                if self.peek()[1] == ":":
                    start_expr: ExprNode = LiteralNode(0, "Int")
                    self.consume(":")
                    end_expr: ExprNode = LiteralNode(-1, "Int") if self.peek()[1] == "]" else self.parse_ternary()
                    self.consume("]")
                    node = IndexNode(node, BinaryOpNode(":", start_expr, end_expr))
                else:
                    key_expr = self.parse_ternary()
                    if self.peek()[1] == ":":
                        self.consume(":")
                        end_expr = LiteralNode(-1, "Int") if self.peek()[1] == "]" else self.parse_ternary()
                        self.consume("]")
                        node = IndexNode(node, BinaryOpNode(":", key_expr, end_expr))
                    else:
                        self.consume("]")
                        node = IndexNode(node, key_expr)
            else:
                break
        return node

    def parse_args(self) -> List[ExprNode]:
        args = []
        if self.peek()[1] != ")":
            args.append(self.parse_ternary())
            while self.peek()[1] == ",":
                self.consume(",")
                args.append(self.parse_ternary())
        return args

    def parse_primary(self) -> ExprNode:
        tok = self.peek()
        if tok[0] == "NUMBER":
            self.consume()
            return LiteralNode(tok[1], "Int")
        if tok[0] == "FLOAT":
            self.consume()
            return LiteralNode(tok[1], "Real")
        if tok[0] == "STRING":
            self.consume()
            return LiteralNode(tok[1], "String")
        if tok[0] == "PATH":
            self.consume()
            return LiteralNode(tok[1], "Path")
        if tok[1] == "true":
            self.consume()
            return LiteralNode(True, "Bool")
        if tok[1] == "false":
            self.consume()
            return LiteralNode(False, "Bool")
        if tok[1] == "null":
            self.consume()
            return LiteralNode(None, "Null")
        if tok[1] == "(":
            self.consume("(")
            node = self.parse_ternary()
            self.consume(")")
            return node
        if tok[1] == "[":
            self.consume("[")
            elems = []
            if self.peek()[1] != "]":
                elems.append(self.parse_ternary())
                while self.peek()[1] == ",":
                    self.consume(",")
                    if self.peek()[1] == "]":
                        break
                    elems.append(self.parse_ternary())
            self.consume("]")
            return ListNode(elems)
        if tok[1] == "{":
            self.consume("{")
            entries: List[Tuple[ExprNode, ExprNode]] = []
            if self.peek()[1] != "}":
                k = self.parse_ternary()
                self.consume(":")
                v = self.parse_ternary()
                entries.append((k, v))
                while self.peek()[1] == ",":
                    self.consume(",")
                    if self.peek()[1] == "}":
                        break
                    k = self.parse_ternary()
                    self.consume(":")
                    v = self.parse_ternary()
                    entries.append((k, v))
            self.consume("}")
            return MapNode(entries)
        if tok[0] == "IDENT":
            self.consume()
            return VarNode(tok[1])
        raise SyntaxError(f"Unexpected token in expression: {tok}")


# ---------------------------------------------------------------------------
# Helper Function Definition & Inlining
# ---------------------------------------------------------------------------

@dataclass
class HelperFunction:
    name: str
    params: List[str]
    let_bindings: List[Tuple[str, ExprNode]]
    return_expr: Optional[ExprNode]
    parse_error: Optional[str] = None


def substitute_ast(node: ExprNode, mapping: Dict[str, ExprNode]) -> ExprNode:
    """Substitutes variables in an AST node based on mapping dictionary."""
    if isinstance(node, VarNode):
        if node.name in mapping:
            return mapping[node.name]
        return node
    if isinstance(node, MemberNode):
        new_obj = substitute_ast(node.obj, mapping)
        return MemberNode(new_obj, node.field)
    if isinstance(node, MethodCallNode):
        new_obj = substitute_ast(node.obj, mapping)
        new_args = [substitute_ast(a, mapping) for a in node.args]
        return MethodCallNode(new_obj, node.method_name, new_args)
    if isinstance(node, IndexNode):
        return IndexNode(substitute_ast(node.obj, mapping), substitute_ast(node.key, mapping))
    if isinstance(node, TernaryNode):
        return TernaryNode(
            substitute_ast(node.cond, mapping),
            substitute_ast(node.true_expr, mapping),
            substitute_ast(node.false_expr, mapping),
        )
    if isinstance(node, TypeCheckNode):
        return TypeCheckNode(substitute_ast(node.expr, mapping), node.target_type)
    if isinstance(node, BinaryOpNode):
        return BinaryOpNode(node.op, substitute_ast(node.left, mapping), substitute_ast(node.right, mapping))
    if isinstance(node, UnaryOpNode):
        return UnaryOpNode(node.op, substitute_ast(node.expr, mapping))
    if isinstance(node, CallNode):
        new_args = [substitute_ast(a, mapping) for a in node.args]
        return CallNode(node.func_name, new_args)
    if isinstance(node, ListNode):
        return ListNode([substitute_ast(e, mapping) for e in node.elements])
    if isinstance(node, MapNode):
        return MapNode([(substitute_ast(k, mapping), substitute_ast(v, mapping)) for k, v in node.entries])
    return node


def _substitute_path_wildcards(node: ExprNode, mapping: Dict[str, ExprNode]) -> ExprNode:
    """Rewrites wildcard VarNodes and $(wildcard) path interpolations using mapping."""
    if not mapping:
        return node
    rewritten = substitute_ast(node, mapping)

    def _rewrite_paths(n: ExprNode) -> ExprNode:
        if isinstance(n, LiteralNode) and n.sort == "Path" and isinstance(n.val, str):
            new_val = n.val
            for old_name, replacement in mapping.items():
                token = f"$({old_name})"
                if token in new_val:
                    if isinstance(replacement, VarNode):
                        new_val = new_val.replace(token, f"$({replacement.name})")
                    elif isinstance(replacement, LiteralNode):
                        new_val = new_val.replace(token, str(replacement.val))
            return LiteralNode(new_val, "Path") if new_val != n.val else n
        if isinstance(n, MemberNode):
            return MemberNode(_rewrite_paths(n.obj), n.field)
        if isinstance(n, MethodCallNode):
            return MethodCallNode(_rewrite_paths(n.obj), n.method_name, [_rewrite_paths(a) for a in n.args])
        if isinstance(n, IndexNode):
            return IndexNode(_rewrite_paths(n.obj), _rewrite_paths(n.key))
        if isinstance(n, TernaryNode):
            return TernaryNode(_rewrite_paths(n.cond), _rewrite_paths(n.true_expr), _rewrite_paths(n.false_expr))
        if isinstance(n, TypeCheckNode):
            return TypeCheckNode(_rewrite_paths(n.expr), n.target_type)
        if isinstance(n, BinaryOpNode):
            return BinaryOpNode(n.op, _rewrite_paths(n.left), _rewrite_paths(n.right))
        if isinstance(n, UnaryOpNode):
            return UnaryOpNode(n.op, _rewrite_paths(n.expr))
        if isinstance(n, CallNode):
            return CallNode(n.func_name, [_rewrite_paths(a) for a in n.args])
        if isinstance(n, ListNode):
            return ListNode([_rewrite_paths(e) for e in n.elements])
        if isinstance(n, MapNode):
            return MapNode([(_rewrite_paths(k), _rewrite_paths(v)) for k, v in n.entries])
        return n

    return _rewrite_paths(rewritten)


def check_inlined_helper_errors(
    node: ExprNode, functions: Dict[str, HelperFunction], visited: Optional[Set[str]] = None
) -> Optional[str]:
    """Detects whether an expression invokes any helper function that failed to parse."""
    if node is None:
        return None
    if visited is None:
        visited = set()

    if isinstance(node, CallNode):
        if node.func_name in functions and node.func_name not in visited:
            fn = functions[node.func_name]
            if fn.parse_error:
                return fn.parse_error
            next_visited = visited | {node.func_name}
            for _, let_expr in fn.let_bindings:
                err = check_inlined_helper_errors(let_expr, functions, next_visited)
                if err:
                    return err
            if fn.return_expr:
                err = check_inlined_helper_errors(fn.return_expr, functions, next_visited)
                if err:
                    return err
        for a in node.args:
            err = check_inlined_helper_errors(a, functions, visited)
            if err:
                return err
    elif isinstance(node, MethodCallNode):
        return check_inlined_helper_errors(node.obj, functions, visited) or next(
            (e for e in (check_inlined_helper_errors(a, functions, visited) for a in node.args) if e),
            None,
        )
    elif isinstance(node, IndexNode):
        return check_inlined_helper_errors(node.obj, functions, visited) or check_inlined_helper_errors(
            node.key, functions, visited
        )
    elif isinstance(node, TernaryNode):
        return (
            check_inlined_helper_errors(node.cond, functions, visited)
            or check_inlined_helper_errors(node.true_expr, functions, visited)
            or check_inlined_helper_errors(node.false_expr, functions, visited)
        )
    elif isinstance(node, TypeCheckNode):
        return check_inlined_helper_errors(node.expr, functions, visited)
    elif isinstance(node, BinaryOpNode):
        return check_inlined_helper_errors(node.left, functions, visited) or check_inlined_helper_errors(
            node.right, functions, visited
        )
    elif isinstance(node, UnaryOpNode):
        return check_inlined_helper_errors(node.expr, functions, visited)
    elif isinstance(node, MemberNode):
        return check_inlined_helper_errors(node.obj, functions, visited)
    elif isinstance(node, ListNode):
        for e in node.elements:
            err = check_inlined_helper_errors(e, functions, visited)
            if err:
                return err
    elif isinstance(node, MapNode):
        for k, v in node.entries:
            err = check_inlined_helper_errors(k, functions, visited) or check_inlined_helper_errors(v, functions, visited)
            if err:
                return err
    return None


def inline_functions(node: ExprNode, functions: Dict[str, HelperFunction], depth: int = 0) -> ExprNode:
    """Recursively inlines helper function calls and their let-bindings."""
    if depth > 20:
        return node  # recursion guard

    if isinstance(node, CallNode):
        if node.func_name in functions:
            fn = functions[node.func_name]
            if fn.return_expr is None:
                return node
            mapping: Dict[str, ExprNode] = {}
            for p, a in zip(fn.params, node.args):
                mapping[p] = inline_functions(a, functions, depth + 1)
            for var_name, var_expr in fn.let_bindings:
                subbed_let = substitute_ast(var_expr, mapping)
                mapping[var_name] = inline_functions(subbed_let, functions, depth + 1)
            subbed_ret = substitute_ast(fn.return_expr, mapping)
            return inline_functions(subbed_ret, functions, depth + 1)
        else:
            inlined_args = [inline_functions(a, functions, depth + 1) for a in node.args]
            return CallNode(node.func_name, inlined_args)

    if isinstance(node, MethodCallNode):
        new_obj = inline_functions(node.obj, functions, depth)
        new_args = [inline_functions(a, functions, depth) for a in node.args]
        return MethodCallNode(new_obj, node.method_name, new_args)

    if isinstance(node, IndexNode):
        return IndexNode(inline_functions(node.obj, functions, depth), inline_functions(node.key, functions, depth))

    if isinstance(node, TernaryNode):
        return TernaryNode(
            inline_functions(node.cond, functions, depth),
            inline_functions(node.true_expr, functions, depth),
            inline_functions(node.false_expr, functions, depth),
        )

    if isinstance(node, TypeCheckNode):
        return TypeCheckNode(inline_functions(node.expr, functions, depth), node.target_type)

    if isinstance(node, BinaryOpNode):
        return BinaryOpNode(node.op, inline_functions(node.left, functions, depth), inline_functions(node.right, functions, depth))

    if isinstance(node, UnaryOpNode):
        return UnaryOpNode(node.op, inline_functions(node.expr, functions, depth))

    if isinstance(node, MemberNode):
        return MemberNode(inline_functions(node.obj, functions, depth), node.field)

    if isinstance(node, ListNode):
        return ListNode([inline_functions(e, functions, depth) for e in node.elements])
    if isinstance(node, MapNode):
        return MapNode(
            [(inline_functions(k, functions, depth), inline_functions(v, functions, depth)) for k, v in node.entries]
        )

    return node


# ---------------------------------------------------------------------------
# Firestore Rules Structural Parser
# ---------------------------------------------------------------------------

@dataclass
class AllowRule:
    path: str
    operations: List[str]
    condition_raw: str
    condition_ast: Optional[ExprNode]
    wildcards: List[str]
    service_type: str = "firestore"  # "firestore" or "storage"
    raw_operations: Optional[List[str]] = None
    parse_error: Optional[str] = None


@dataclass
class InvariantAnnotation:
    path: str
    operation: Optional[str]  # e.g. "read", "update" or None
    expression_raw: str
    expression_ast: Optional[ExprNode]
    parse_error: Optional[str] = None


@dataclass
class FirebaseTarget:
    file_path: str
    path: str
    operation: str  # "get", "list", "create", "update", "delete", "read", "write"
    rule_sql: str
    rule_ast: Optional[ExprNode]
    invariant_sql: str
    invariant_ast: Optional[ExprNode]
    wildcards: List[str]
    source: str = "EXPLICIT"
    description: Optional[str] = None
    plain_english: Optional[str] = None
    evidence: Optional[str] = None
    service_type: str = "firestore"
    status_override: Optional[str] = None
    override_reason: Optional[str] = None
    raw_operation: Optional[str] = None
    parse_error: Optional[str] = None


def extract_balanced_braces(text: str, start_brace_pos: int) -> Tuple[str, int]:
    """Extracts balanced braces content handling nested braces and strings cleanly."""
    depth = 1
    i = start_brace_pos + 1
    in_single_quote = False
    in_double_quote = False

    while i < len(text) and depth > 0:
        c = text[i]
        if c == "'" and not in_double_quote and (i == 0 or text[i - 1] != "\\"):
            in_single_quote = not in_single_quote
        elif c == '"' and not in_single_quote and (i == 0 or text[i - 1] != "\\"):
            in_double_quote = not in_double_quote
        elif not in_single_quote and not in_double_quote:
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
        i += 1

    if depth == 0:
        return text[start_brace_pos + 1 : i - 1], i
    return text[start_brace_pos + 1 :], len(text)


def _split_top_level_semicolons(body_text: str) -> List[str]:
    """Splits statements on ';' outside quotes and parentheses."""
    stmts: List[str] = []
    cur: List[str] = []
    depth = 0
    in_quote: Optional[str] = None
    i = 0
    while i < len(body_text):
        c = body_text[i]
        if in_quote:
            cur.append(c)
            if c == "\\" and i + 1 < len(body_text):
                i += 1
                cur.append(body_text[i])
            elif c == in_quote:
                in_quote = None
            i += 1
            continue
        if c in ("'", '"'):
            in_quote = c
            cur.append(c)
        elif c in ("(", "["):
            depth += 1
            cur.append(c)
        elif c in (")", "]"):
            depth = max(0, depth - 1)
            cur.append(c)
        elif c == ";" and depth == 0:
            s = "".join(cur).strip()
            if s:
                stmts.append(s)
            cur = []
        else:
            cur.append(c)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        stmts.append(tail)
    return stmts


def parse_function_block(
    body_text: str, fn_name: str = ""
) -> Tuple[List[Tuple[str, ExprNode]], Optional[ExprNode], Optional[str]]:
    """Parses let bindings and return statement inside a helper function body without silent true fallback."""
    let_bindings: List[Tuple[str, ExprNode]] = []
    return_expr: Optional[ExprNode] = None
    parse_err: Optional[str] = None

    cleaned_body = strip_rules_comments(body_text)
    statements = _split_top_level_semicolons(cleaned_body)
    for stmt in statements:
        if stmt.startswith("let "):
            m_let = re.match(r"^let\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*([\s\S]+)$", stmt)
            if m_let:
                var_name = m_let.group(1)
                expr_str = m_let.group(2)
                try:
                    ast_node = ExprParser(tokenize_expr(expr_str)).parse()
                    let_bindings.append((var_name, ast_node))
                except Exception as e:
                    parse_err = f"Function '{fn_name}' let '{var_name}' syntax error: {e}"
            else:
                parse_err = f"Function '{fn_name}' unparseable let statement: {stmt[:60]}"
        elif stmt.startswith("return "):
            expr_str = stmt[len("return ") :].strip()
            try:
                return_expr = ExprParser(tokenize_expr(expr_str)).parse()
            except Exception as e:
                parse_err = f"Function '{fn_name}' return syntax error: {e}"
        else:
            parse_err = f"Function '{fn_name}' unsupported statement: {stmt[:60]}"

    if return_expr is None and parse_err is None:
        parse_err = f"Function '{fn_name}' missing return expression"

    return let_bindings, return_expr, parse_err


def parse_firestore_functions(content: str) -> Dict[str, HelperFunction]:
    """Collects all helper function definitions with balanced braces from a .rules file."""
    functions: Dict[str, HelperFunction] = {}
    func_pattern = re.compile(
        r"function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]*)\)\s*\{"
    )
    for m in func_pattern.finditer(content):
        fn_name = m.group(1)
        params = [p.strip() for p in m.group(2).split(",") if p.strip()]
        body, _ = extract_balanced_braces(content, m.end() - 1)
        let_bindings, ret_expr, parse_err = parse_function_block(body, fn_name=fn_name)
        functions[fn_name] = HelperFunction(fn_name, params, let_bindings, ret_expr, parse_error=parse_err)
    return functions


def extract_wildcards(path: str) -> List[str]:
    """Extracts all wildcard names from a match path (e.g. {userId} -> userId, {document=**} -> document)."""
    return re.findall(r"\{([a-zA-Z0-9_]+)(?:=\*{1,2})?\}", path)


def clean_display_path(full_path: str) -> str:
    """Cleans a Firestore path for display, stripping boilerplate database prefixes."""
    p = re.sub(r"/+", "/", full_path)
    prefix = "/databases/{database}/documents"
    if p.startswith(prefix):
        p = p[len(prefix) :]
    if not p.startswith("/"):
        p = "/" + p
    return p


@dataclass(frozen=True)
class _PathSegment:
    kind: str  # "LITERAL", "SINGLE", "MULTI"
    value: str


def _parse_rules_version(content: str) -> str:
    """Extracts Firestore rules_version ('1' or '2'); defaults to '2'."""
    m = re.search(r"^\s*rules_version\s*=\s*['\"]?(\d+)['\"]?\s*;", content or "", re.MULTILINE)
    return m.group(1) if m else "2"


def _parse_match_segments(path: str) -> List[_PathSegment]:
    """Parses a cleaned Firestore/Storage match path into typed segments."""
    segs: List[_PathSegment] = []
    for raw in clean_display_path(path).strip("/").split("/"):
        if not raw:
            continue
        m_multi = re.match(r"^\{([a-zA-Z0-9_]+)=\*\*\}$", raw)
        if m_multi:
            segs.append(_PathSegment("MULTI", m_multi.group(1)))
            continue
        m_single = re.match(r"^\{([a-zA-Z0-9_]+)(?:=\*)?\}$", raw)
        if m_single:
            segs.append(_PathSegment("SINGLE", m_single.group(1)))
            continue
        segs.append(_PathSegment("LITERAL", raw))
    return segs


def match_rule_path_to_target(
    rule_path: str,
    target_path: str,
    allow_zero_multi: bool = True,
) -> Optional[Dict[str, ExprNode]]:
    """Checks whether rule_path covers all documents matched by target_path.

    Supports literal segments, single-segment {var}/{var=*} wildcards, and recursive
    {var=**} wildcards (0+ segments in rules_version '2', 1+ in '1').
    Returns a wildcard substitution map from rule_path wildcards to target_path
    expressions (VarNode or LiteralNode), or None if rule_path does not cover target_path.
    """
    r_segs = _parse_match_segments(rule_path)
    t_segs = _parse_match_segments(target_path)
    if not r_segs and not t_segs:
        return {}
    if not r_segs:
        return None

    min_multi = 0 if allow_zero_multi else 1

    def _match(ri: int, ti: int) -> Optional[Dict[str, ExprNode]]:
        if ri == len(r_segs) and ti == len(t_segs):
            return {}
        if ri == len(r_segs):
            return None

        rs = r_segs[ri]
        if rs.kind == "MULTI":
            remaining = len(t_segs) - ti
            if ri == len(r_segs) - 1:
                if remaining >= min_multi:
                    return {}
                return None
            for consume in range(min_multi, remaining + 1):
                tail = _match(ri + 1, ti + consume)
                if tail is not None:
                    return tail
            return None

        if ti >= len(t_segs):
            return None

        ts = t_segs[ti]
        if ts.kind == "MULTI":
            return None

        if rs.kind == "LITERAL":
            if ts.kind == "LITERAL" and rs.value == ts.value:
                return _match(ri + 1, ti + 1)
            return None

        # rs.kind == "SINGLE"
        tail = _match(ri + 1, ti + 1)
        if tail is None:
            return None
        if ts.kind == "LITERAL":
            tail.setdefault(rs.value, LiteralNode(ts.value, "String"))
        elif rs.value != ts.value:
            tail.setdefault(rs.value, VarNode(ts.value))
        return tail

    return _match(0, 0)


def _match_overlapping_rules(
    target_path: str,
    target_op: str,
    allow_rules: List[AllowRule],
    allow_zero_multi: bool = True,
    allow_single_same_path_fallback: bool = True,
) -> List[Tuple[AllowRule, Dict[str, ExprNode]]]:
    """Finds all AllowRules covering target_path for target_op, ordered exact-first with wildcard mappings."""
    norm_op = (target_op or "read").lower().strip()
    accepted_ops = OPERATION_EXPANSIONS.get(norm_op, [norm_op])

    exact_matches: List[Tuple[AllowRule, Dict[str, ExprNode]]] = []
    broader_matches: List[Tuple[AllowRule, Dict[str, ExprNode]]] = []

    for r in allow_rules:
        op_matches = (
            not norm_op
            or norm_op in (r.raw_operations or [])
            or any(op in accepted_ops for op in r.operations)
        )
        if not op_matches:
            continue
        if r.path == target_path:
            exact_matches.append((r, {}))
            continue
        mapping = match_rule_path_to_target(r.path, target_path, allow_zero_multi=allow_zero_multi)
        if mapping is not None:
            broader_matches.append((r, mapping))

    matched = exact_matches + broader_matches
    if not matched and allow_single_same_path_fallback:
        same_path = [r for r in allow_rules if r.path == target_path]
        if len(same_path) == 1:
            matched = [(same_path[0], {})]
    return matched


def _combine_matched_rule_asts(
    target_path: str,
    matched_pairs: List[Tuple[AllowRule, Dict[str, ExprNode]]],
    omit_false_when_nonempty: bool = False,
) -> Tuple[Optional[ExprNode], str, List[str]]:
    """OR-combines matched AllowRules with wildcard alignment into (combined_ast, combined_sql, wildcards)."""
    effective_pairs = matched_pairs
    if omit_false_when_nonempty:
        non_false = [
            (r, m)
            for r, m in matched_pairs
            if not (
                isinstance(r.condition_ast, LiteralNode)
                and r.condition_ast.sort == "Bool"
                and r.condition_ast.val is False
            )
        ]
        if non_false:
            effective_pairs = non_false

    all_wildcards: List[str] = []
    for w in extract_wildcards(target_path):
        if w not in all_wildcards:
            all_wildcards.append(w)

    combined_ast: Optional[ExprNode] = None
    raw_parts: List[str] = []
    for r, mapping in effective_pairs:
        for w in r.wildcards:
            if w not in mapping and w not in all_wildcards:
                all_wildcards.append(w)
        if r.condition_ast is None:
            raw_parts.append(r.condition_raw)
            continue
        aligned = _substitute_path_wildcards(r.condition_ast, mapping)
        raw_part = expr_to_firestore_str(aligned) if mapping else r.condition_raw
        raw_parts.append(raw_part)
        combined_ast = aligned if combined_ast is None else BinaryOpNode("||", combined_ast, aligned)

    return combined_ast, " || ".join(raw_parts), all_wildcards


def extract_match_path(text: str, pos: int) -> Tuple[str, int]:
    """Scans forward from 'match' keyword to find the full path and opening '{' of the block."""
    p = pos + 5
    while p < len(text) and text[p].isspace():
        p += 1
    start = p
    while p < len(text):
        if text[p] == "{":
            # Check if this is a wildcard like {userId} or {document=**}
            j = p + 1
            while j < len(text) and text[j] not in ("}", " ", "\t", "\n", "/"):
                j += 1
            if j < len(text) and text[j] == "}":
                p = j + 1
                continue
            else:
                break
        p += 1
    path = text[start:p].strip()
    return path, p + 1


def _scan_allow_statement(text: str, pos: int) -> Optional[Tuple[str, str, int]]:
    """Scans an `allow <ops> [: if <cond>];` statement skipping comments and strings cleanly."""
    m_hdr = re.match(r"^allow\s+([^:;]+)", text[pos:])
    if not m_hdr:
        return None
    ops_raw = m_hdr.group(1)
    p = pos + m_hdr.end()
    while p < len(text) and text[p].isspace():
        p += 1

    if p < len(text) and text[p] == ";":
        return ops_raw, "true", p + 1

    if p >= len(text) or text[p] != ":":
        return None
    p += 1
    while p < len(text) and text[p].isspace():
        p += 1

    if text[p : p + 2] == "if" and (p + 2 == len(text) or text[p + 2].isspace() or text[p + 2] == "("):
        p += 2
    cond_start = p
    n = len(text)
    in_quote: Optional[str] = None
    while p < n:
        c = text[p]
        if in_quote:
            if c == "\\" and p + 1 < n:
                p += 2
                continue
            if c == in_quote:
                in_quote = None
            p += 1
            continue
        if c in ("'", '"'):
            in_quote = c
            p += 1
            continue
        if text[p : p + 2] == "//":
            nl = text.find("\n", p + 2)
            p = n if nl == -1 else nl + 1
            continue
        if text[p : p + 2] == "/*":
            end_c = text.find("*/", p + 2)
            p = n if end_c == -1 else end_c + 2
            continue
        if c == ";":
            cond_str = text[cond_start:p].strip()
            return ops_raw, cond_str or "true", p + 1
        p += 1
    return None


@dataclass
class TrustGraphInfo:
    trusted_paths: Set[str] = field(default_factory=set)
    trusted_field_refs: Set[str] = field(default_factory=set)
    trust_escalation_targets: List[FirebaseTarget] = field(default_factory=list)
    trusted_branches_by_rule: Dict[int, List[ExprNode]] = field(default_factory=dict)
    trusted_mod_branches_by_rule: Dict[int, List[ExprNode]] = field(default_factory=dict)


def _normalize_ref_path(raw_path: str) -> str:
    """Normalizes a Firestore /databases/$(database)/documents/... path into /col/doc segments."""
    p = re.sub(r"/+", "/", raw_path.strip())
    p = re.sub(r"^/databases/[^/]+/documents", "", p)
    if not p.startswith("/"):
        p = "/" + p
    return p


def _path_matches_rule(norm_ref_path: str, rule_path: str) -> bool:
    """Matches a concrete/interpolated referenced path against a Firestore rule match path by segments."""
    ref_segs = [s for s in norm_ref_path.strip("/").split("/") if s]
    rule_segs = [s for s in rule_path.strip("/").split("/") if s]
    if not ref_segs or not rule_segs:
        return False

    for idx, rseg in enumerate(rule_segs):
        if rseg.startswith("{") and rseg.endswith("=**}"):
            return True
        if idx >= len(ref_segs):
            return False
        ref_seg = ref_segs[idx]
        if rseg.startswith("{") and rseg.endswith("}"):
            continue
        if ref_seg.startswith("$(") and ref_seg.endswith(")"):
            continue
        if rseg != ref_seg:
            return False

    return len(ref_segs) == len(rule_segs)


def _collect_external_lookups(node: Optional[ExprNode]) -> List[Tuple[str, str, Optional[str], ExprNode]]:
    """Extracts external get(...) and exists(...) lookups from an inlined ExprNode AST."""
    if node is None:
        return []
    lookups: List[Tuple[str, str, Optional[str], ExprNode]] = []

    def walk(n: ExprNode, negated: bool = False) -> None:
        if isinstance(n, UnaryOpNode) and n.op == "!":
            walk(n.expr, not negated)
            return

        # Pattern 1: get(/path).data.field
        if (
            isinstance(n, MemberNode)
            and isinstance(n.obj, MemberNode)
            and n.obj.field == "data"
            and isinstance(n.obj.obj, CallNode)
            and n.obj.obj.func_name == "get"
            and n.obj.obj.args
        ):
            raw_p = expr_to_firestore_str(n.obj.obj.args[0])
            lookups.append(("get", raw_p, n.field, n))
            return

        # Pattern 2: get(/path).data.get('field', default)
        if (
            isinstance(n, MethodCallNode)
            and n.method_name == "get"
            and n.args
            and isinstance(n.obj, MemberNode)
            and n.obj.field == "data"
            and isinstance(n.obj.obj, CallNode)
            and n.obj.obj.func_name == "get"
            and n.obj.obj.args
        ):
            raw_p = expr_to_firestore_str(n.obj.obj.args[0])
            f_arg = n.args[0]
            if isinstance(f_arg, LiteralNode):
                f_name = str(f_arg.val)
            elif isinstance(f_arg, ListNode) and f_arg.elements:
                f_name = "_".join(
                    str(e.val) if isinstance(e, LiteralNode) else expr_to_firestore_str(e)
                    for e in f_arg.elements
                )
            else:
                f_name = None
            lookups.append(("get", raw_p, f_name, n))
            return

        # Pattern 3: bare get(/path) or exists(/path)
        if isinstance(n, CallNode) and n.func_name in ("get", "exists") and n.args:
            raw_p = expr_to_firestore_str(n.args[0])
            lkind = "not_exists" if (n.func_name == "exists" and negated) else n.func_name
            lookups.append((lkind, raw_p, None, n))
            for a in n.args:
                walk(a, negated)
            return

        for attr in ("obj", "expr", "left", "right", "cond", "true_expr", "false_expr", "key"):
            child = getattr(n, attr, None)
            if isinstance(child, ExprNode):
                walk(child, negated)
        for child_list_attr in ("args", "elements"):
            clist = getattr(n, child_list_attr, None)
            if clist:
                for c in clist:
                    if isinstance(c, ExprNode):
                        walk(c, negated)

    walk(node)
    return lookups


NEGATIVE_RESTRICTION_FIELDS = {
    "isbanned",
    "is_banned",
    "banned",
    "banned_users",
    "bannedusers",
    "isdisabled",
    "is_disabled",
    "disabled",
    "commentsdisabled",
    "comments_disabled",
    "suspended",
    "issuspended",
    "is_suspended",
    "blocked",
    "isblocked",
    "is_blocked",
    "blocked_users",
    "blockedusers",
    "muted",
    "ismuted",
    "is_muted",
    "locked",
    "islocked",
    "is_locked",
}

_OWNER_FIELD_CANDIDATES = (
    "userId",
    "user_id",
    "authorId",
    "author_id",
    "creatorId",
    "creator_id",
    "ownerId",
    "owner_id",
    "created_by",
    "createdBy",
    "senderId",
    "sender_id",
)

_OWNER_WILDCARD_LOWER = {
    "userid",
    "uid",
    "ownerid",
    "authorid",
    "creatorid",
    "senderid",
}

_MOD_CAPABILITY_KEYWORDS = (
    "review",
    "mod",
    "report",
    "ban",
    "admin",
    "manage",
    "delete",
    "mute",
    "warn",
    "flag",
    "audit",
    "staff",
)


def _is_negative_restriction_field(field_name: Optional[str]) -> bool:
    """Returns True for negative penalty/lockout/ban/disabled flags (not privilege elevation)."""
    if not field_name:
        return False
    fl = field_name.lower()
    if fl in NEGATIVE_RESTRICTION_FIELDS:
        return True
    return any(tok in fl for tok in ("banned", "disabled", "suspended", "blocked", "muted"))


def _is_privilege_field(field_name: Optional[str]) -> bool:
    """Returns True for admin/role/permission/capability fields (excluding negative restriction flags)."""
    if not field_name or _is_negative_restriction_field(field_name):
        return False
    fl = field_name.lower()
    if any(kw in fl for kw in ("admin", "moderator", "staff", "super", "role", "perm", "privilege")):
        return True
    if fl.startswith("can_") or (fl.startswith("can") and len(field_name) > 3 and field_name[3].isupper()):
        return True
    return False


def _is_account_or_config_path(norm_ref: str, wr_path: str) -> bool:
    """Checks whether a path refers to user/account/role/admin/config documents."""
    from .universal_laws import ACCOUNT_ROLE_ENTITIES
    from .repo_scanner import normalize_entity_name

    for p in (norm_ref, wr_path):
        ent = normalize_entity_name(p)
        if ent in ACCOUNT_ROLE_ENTITIES:
            return True
        pl = p.lower()
        if any(k in pl for k in ("/admin", "/roles", "/permissions", "/app_config", "/config", "/settings")):
            return True
    return False


def _neutralize_attacker_admin_vars(compiler: "FirebaseZ3Compiler", solver: z3.Solver) -> None:
    """Forces privilege/admin/capability token and cross-resource claim variables to non-admin values when probing attacker writes."""
    priv_kws = ("admin", "mod", "staff", "super", "role", "perm", "privilege")
    neg_kws = ("banned", "disabled", "suspended", "blocked", "muted")

    for vname, var_expr in compiler.variables.items():
        vl = vname.lower()
        sort = compiler.var_sorts.get(vname, "String")
        if any(nb in vl for nb in neg_kws):
            continue

        is_priv_name = any(k in vl for k in priv_kws) or bool(re.search(r"_(?:can[A-Z]|can_)", vname))
        if vname.startswith("auth_token_") or vname.startswith("ref_") or vname.startswith("exists_"):
            if sort == "Bool":
                if is_priv_name or vname.startswith("exists_"):
                    solver.add(var_expr == z3.BoolVal(False))
            elif sort == "String" and "role" in vl:
                solver.add(z3.Not(z3.Or(var_expr == z3.StringVal("admin"), var_expr == z3.StringVal("moderator"), var_expr == z3.StringVal("superadmin"))))
        elif vname.startswith("in_") and ("_in_ref_" in vname or "_in_auth_token_" in vname):
            if sort == "Bool" and is_priv_name:
                solver.add(var_expr == z3.BoolVal(False))
        elif vname.startswith(("list_ref_", "list_auth_token_")):
            if sort == "Bool" and is_priv_name:
                solver.add(var_expr == z3.BoolVal(False))


def _find_owner_vars_for_rule(compiler: "FirebaseZ3Compiler", wildcards: List[str], op: str) -> List[z3.ExprRef]:
    """Finds symbolic owner variables (path wildcards or doc/new owner fields) registered in compiler."""
    owners: List[z3.ExprRef] = []
    seen_names: Set[str] = set()
    for w in wildcards:
        if w.lower() in _OWNER_WILDCARD_LOWER:
            vn = f"path_{w}"
            if vn in compiler.variables and vn not in seen_names:
                seen_names.add(vn)
                owners.append(compiler.variables[vn])

    prefix = "new_" if op == "create" else "doc_"
    for cand in _OWNER_FIELD_CANDIDATES:
        vn = f"{prefix}{cand}"
        if vn in compiler.variables and compiler.var_sorts.get(vn) == "String" and vn not in seen_names:
            seen_names.add(vn)
            owners.append(compiler.variables[vn])
    return owners


_HASH_FORMAT_METHODS = {
    "tohexstring",
    "tobase64",
    "lower",
    "tolower",
    "upper",
    "toupper",
    "utf8",
}

_HASHING_ALGORITHMS = {
    "sha256",
    "sha512",
    "md5",
    "crc32",
    "crc32c",
}


def _unwrap_hash_expr(node: Optional[ExprNode]) -> Optional[Tuple[str, List[ExprNode]]]:
    """Unwraps hashing.<algo>(args)[.toHexString().lower()...] into (algo_name, args)."""
    cur = node
    while isinstance(cur, MethodCallNode) and not cur.args and cur.method_name.lower() in _HASH_FORMAT_METHODS:
        cur = cur.obj
    if (
        isinstance(cur, MethodCallNode)
        and isinstance(cur.obj, VarNode)
        and cur.obj.name == "hashing"
        and cur.method_name.lower() in _HASHING_ALGORITHMS
    ):
        return f"hashing_{cur.method_name.lower()}", list(cur.args)
    if isinstance(cur, CallNode) and cur.func_name.startswith("hashing."):
        algo = cur.func_name.split(".", 1)[1].lower()
        if algo in _HASHING_ALGORITHMS:
            return f"hashing_{algo}", list(cur.args)
    return None


def _expr_contains_auth_uid(node: Optional[ExprNode]) -> bool:
    """Checks whether request.auth.uid appears in an expression outside external get/exists calls."""
    if node is None:
        return False
    if isinstance(node, MemberNode) and node.full_name() == "request.auth.uid":
        return True
    if isinstance(node, CallNode) and node.func_name in ("get", "exists"):
        return False
    for attr in ("obj", "expr", "left", "right", "cond", "true_expr", "false_expr", "key"):
        c = getattr(node, attr, None)
        if isinstance(c, ExprNode) and _expr_contains_auth_uid(c):
            return True
    for list_attr in ("args", "elements"):
        clist = getattr(node, list_attr, None)
        if clist:
            for c in clist:
                if isinstance(c, ExprNode) and _expr_contains_auth_uid(c):
                    return True
    return False


def _is_caller_hash_expr(node: Optional[ExprNode]) -> bool:
    """Returns True if node is hashing.*(...) bound directly to request.auth.uid."""
    h_info = _unwrap_hash_expr(node)
    if h_info is None:
        return False
    _, args = h_info
    return any(_expr_contains_auth_uid(a) for a in args)


def _extract_doc_array_field(node: ExprNode, target_container: str) -> Optional[str]:
    """Extracts field name if node accesses resource.data.<field> or request.resource.data.<field>."""
    if isinstance(node, MemberNode):
        fn = node.full_name()
        if target_container == "doc":
            for pref in ("resource.data.", "doc."):
                if fn.startswith(pref):
                    return fn[len(pref) :].split(".")[0]
        elif target_container == "new":
            for pref in ("request.resource.data.", "new."):
                if fn.startswith(pref):
                    return fn[len(pref) :].split(".")[0]
    elif isinstance(node, MethodCallNode) and node.method_name == "get" and node.args and isinstance(node.obj, MemberNode):
        fn = node.obj.full_name()
        expected = ("resource.data", "doc") if target_container == "doc" else ("request.resource.data", "new")
        if fn in expected and isinstance(node.args[0], LiteralNode) and isinstance(node.args[0].val, str):
            return node.args[0].val
    return None


def _is_membership_eq_unchanged(node: ExprNode, field_name: str) -> bool:
    """Checks `request.resource.data.<field> == resource.data.<field>` (either order)."""
    if not isinstance(node, BinaryOpNode) or node.op != "==":
        return False
    l_new = _extract_doc_array_field(node.left, "new")
    r_doc = _extract_doc_array_field(node.right, "doc")
    if l_new == field_name and r_doc == field_name:
        return True
    l_doc = _extract_doc_array_field(node.left, "doc")
    r_new = _extract_doc_array_field(node.right, "new")
    return l_doc == field_name and r_new == field_name


def _is_size_plus_one(node: ExprNode, field_name: str) -> bool:
    """Checks `new.<field>.size() == doc.<field>.size() + 1` (any operand order)."""
    if not isinstance(node, BinaryOpNode) or node.op != "==":
        return False

    def _is_size_of(n: ExprNode, container: str) -> bool:
        return (
            isinstance(n, MethodCallNode)
            and n.method_name == "size"
            and not n.args
            and _extract_doc_array_field(n.obj, container) == field_name
        )

    def _is_doc_size_plus_one(n: ExprNode) -> bool:
        if not isinstance(n, BinaryOpNode) or n.op != "+":
            return False
        if _is_size_of(n.left, "doc") and isinstance(n.right, LiteralNode) and n.right.sort == "Int" and n.right.val == 1:
            return True
        if _is_size_of(n.right, "doc") and isinstance(n.left, LiteralNode) and n.left.sort == "Int" and n.left.val == 1:
            return True
        return False

    return (_is_size_of(node.left, "new") and _is_doc_size_plus_one(node.right)) or (
        _is_size_of(node.right, "new") and _is_doc_size_plus_one(node.left)
    )


def _is_bounded_self_add_clause(node: ExprNode, field_name: str) -> bool:
    """Checks that a sub-branch enforces adding ONLY request.auth.uid without removing any existing members."""
    conjs = _split_and_conjuncts(node)
    has_not_in_doc = False
    has_in_new = False
    has_all_doc = False
    has_size_plus_one = False

    for c in conjs:
        # 1. !(request.auth.uid in resource.data.<field>)
        if isinstance(c, UnaryOpNode) and c.op == "!":
            inner = c.expr
            if (
                isinstance(inner, BinaryOpNode)
                and inner.op == "in"
                and isinstance(inner.left, MemberNode)
                and inner.left.full_name() == "request.auth.uid"
                and _extract_doc_array_field(inner.right, "doc") == field_name
            ):
                has_not_in_doc = True
        # 2. request.auth.uid in request.resource.data.<field>
        elif (
            isinstance(c, BinaryOpNode)
            and c.op == "in"
            and isinstance(c.left, MemberNode)
            and c.left.full_name() == "request.auth.uid"
            and _extract_doc_array_field(c.right, "new") == field_name
        ):
            has_in_new = True
        # 3. request.resource.data.<field>.hasAll(resource.data.<field>)
        elif (
            isinstance(c, MethodCallNode)
            and c.method_name == "hasAll"
            and len(c.args) == 1
            and _extract_doc_array_field(c.obj, "new") == field_name
            and _extract_doc_array_field(c.args[0], "doc") == field_name
        ):
            has_all_doc = True
        # 4. request.resource.data.<field>.size() == resource.data.<field>.size() + 1
        elif _is_size_plus_one(c, field_name):
            has_size_plus_one = True

    return has_not_in_doc and has_in_new and has_all_doc and has_size_plus_one


def _is_public_or_invite_gate(conj: ExprNode) -> Optional[str]:
    """Returns 'public' or invite field name if conj gates room join by public/global flag or invite array."""
    if isinstance(conj, BinaryOpNode) and conj.op == "==":
        for side, other in ((conj.left, conj.right), (conj.right, conj.left)):
            if isinstance(other, LiteralNode):
                if other.sort == "String" and str(other.val).lower() in ("global", "public", "open", "community"):
                    if _extract_doc_array_field(side, "doc") is not None:
                        return "public"
                if other.sort == "Bool" and other.val is True:
                    f = _extract_doc_array_field(side, "doc")
                    if f and f.lower() in ("ispublic", "is_public", "isglobal", "is_global", "openjoin", "open_join"):
                        return "public"
    if (
        isinstance(conj, BinaryOpNode)
        and conj.op == "in"
        and isinstance(conj.left, MemberNode)
        and conj.left.full_name() == "request.auth.uid"
    ):
        inv_field = _extract_doc_array_field(conj.right, "doc")
        if inv_field:
            return inv_field
    return None


def _extract_bounded_self_join_field(branch: ExprNode) -> Optional[str]:
    """Returns the membership field name if branch is a bounded self-join update branch, else None."""
    conjs = _split_and_conjuncts(branch)

    # 1. Must enforce diff().affectedKeys().hasOnly(K) with safe membership/invite keys only
    has_only_key_sets: List[List[str]] = []
    for c in conjs:
        if isinstance(c, UnaryOpNode):
            continue
        if (
            isinstance(c, MethodCallNode)
            and c.method_name == "hasOnly"
            and c.args
            and isinstance(c.args[0], ListNode)
            and isinstance(c.obj, MethodCallNode)
            and c.obj.method_name in ("affectedKeys", "changedKeys")
        ):
            k_list = [el.val for el in c.args[0].elements if isinstance(el, LiteralNode) and isinstance(el.val, str)]
            if len(k_list) == len(c.args[0].elements) and k_list:
                has_only_key_sets.append(k_list)

    if not has_only_key_sets:
        return None

    # Use narrowest hasOnly key set
    allowed_keys = min(has_only_key_sets, key=len)
    for k in allowed_keys:
        kl = k.lower()
        if _is_privilege_field(k) or _is_negative_restriction_field(k):
            return None
        if k in _OWNER_FIELD_CANDIDATES or kl in ("balance", "wallet", "credits", "coins", "created_by"):
            return None

    # 2. Must have explicit public/global or invite/member gate
    gates = [g for c in conjs for g in [_is_public_or_invite_gate(c)] if g is not None]
    if not gates:
        return None

    # 3. Verify one key F in allowed_keys has bounded self-add protection and all other keys in allowed_keys are gated invite keys
    for field_name in allowed_keys:
        extra_keys = [k for k in allowed_keys if k != field_name]
        if extra_keys:
            # Extra keys (e.g. invited_participants) only allowed when caller is explicitly in that invite field
            if not all(ek in gates or any(sub in ek.lower() for sub in ("invit", "pending", "request")) and any(g != "public" for g in gates) for ek in extra_keys):
                continue

        if _is_bounded_self_add_clause(branch, field_name) or any(
            _is_membership_eq_unchanged(c, field_name) for c in conjs
        ):
            return field_name

        for c in conjs:
            sub_branches = _extract_or_branches_ast(c)
            if any(_is_bounded_self_add_clause(sb, field_name) for sb in sub_branches):
                if all(
                    _is_membership_eq_unchanged(sb, field_name) or _is_bounded_self_add_clause(sb, field_name)
                    for sb in sub_branches
                ):
                    return field_name

    return None


def _is_numeric_self_quota_lookup(
    caller_rule: AllowRule,
    norm_ref: str,
    ref_field: Optional[str],
    lookup_node: ExprNode,
    write_rules: List[AllowRule],
) -> bool:
    """Checks whether a lookup is a non-privilege, non-financial numeric counter/quota read on the caller's own doc."""
    from .universal_laws import WALLET_KEYWORDS
    from .repo_scanner import normalize_entity_name

    if not ref_field or _is_privilege_field(ref_field) or _is_negative_restriction_field(ref_field):
        return False
    fl = ref_field.lower()
    if any(wk in fl for wk in WALLET_KEYWORDS):
        return False

    ref_ent = normalize_entity_name(norm_ref)
    if ref_ent not in {"user", "users", "profile", "profiles", "account", "accounts"}:
        return False

    # Verify norm_ref refers to caller's own document ($(request.auth.uid) or wildcard bound to request.auth.uid)
    is_caller_doc = "$(request.auth.uid)" in norm_ref or "request.auth.uid" in norm_ref
    if not is_caller_doc and caller_rule.condition_ast is not None:
        m_wc = re.search(r"\$\(([a-zA-Z_][a-zA-Z0-9_]*)\)\s*$", norm_ref)
        if m_wc:
            wc_name = m_wc.group(1)
            for conj in _split_and_conjuncts(caller_rule.condition_ast):
                if isinstance(conj, BinaryOpNode) and conj.op == "==":
                    if (
                        isinstance(conj.left, MemberNode)
                        and conj.left.full_name() == "request.auth.uid"
                        and isinstance(conj.right, VarNode)
                        and conj.right.name == wc_name
                    ) or (
                        isinstance(conj.right, MemberNode)
                        and conj.right.full_name() == "request.auth.uid"
                        and isinstance(conj.left, VarNode)
                        and conj.left.name == wc_name
                    ):
                        is_caller_doc = True
                        break
    if not is_caller_doc:
        return False

    # Must look like a numeric counter/stat/quota lookup
    is_numeric_default = (
        isinstance(lookup_node, MethodCallNode)
        and lookup_node.method_name == "get"
        and len(lookup_node.args) >= 2
        and isinstance(lookup_node.args[1], LiteralNode)
        and lookup_node.args[1].sort in ("Int", "Real")
    )
    is_counter_name = (
        fl.startswith("stats")
        or fl.endswith(("count", "total", "quota", "limit", "score", "used", "tuned_in"))
    )
    if not (is_numeric_default or is_counter_name):
        return False

    # Confirm non-owners cannot modify someone else's self-quota field!
    matching_wr = [wr for wr in write_rules if _path_matches_rule(norm_ref, wr.path)]
    for wr in matching_wr:
        if wr.parse_error or wr.condition_ast is None:
            return False
        if isinstance(wr.condition_ast, LiteralNode) and wr.condition_ast.sort == "Bool" and wr.condition_ast.val is False:
            continue
        mut_ops = [op for op in wr.operations if op in ("create", "update")]
        if not mut_ops and "write" in wr.operations:
            mut_ops = ["create", "update"]
        for op in mut_ops:
            try:
                comp = FirebaseZ3Compiler(wr.wildcards, operation=op, referenced_fields={ref_field})
                comp.infer_types(wr.condition_ast)
                pol_z3 = comp.compile(wr.condition_ast)
                solver = z3.Solver()
                for bg in comp.background_constraints:
                    solver.add(bg)
                solver.add(pol_z3 == z3.BoolVal(True))
                _neutralize_attacker_admin_vars(comp, solver)
                owner_vars = _find_owner_vars_for_rule(comp, wr.wildcards, op)
                if not owner_vars:
                    return False
                solver.add(z3.And(*[comp.auth_uid != ov for ov in owner_vars]))
                if solver.check() == z3.sat:
                    return False
            except Exception:
                return False

    return True


def _is_ref_write_protected(
    norm_ref: str,
    ref_field: Optional[str],
    lookup_kind: str,
    write_rules: List[AllowRule],
) -> Tuple[bool, Optional[AllowRule]]:
    """Checks via AST & Z3 whether a non-admin attacker can create or tamper with a referenced document/field."""
    if lookup_kind == "not_exists":
        return True, None

    matching_wr = [wr for wr in write_rules if _path_matches_rule(norm_ref, wr.path)]
    if not matching_wr:
        # Firestore default denies all client writes when no allow write/create/update rule exists.
        return True, None

    is_caller_self_ref = "$(request.auth.uid)" in norm_ref or "request.auth.uid" in norm_ref
    is_neg_field = _is_negative_restriction_field(ref_field)
    is_priv_field = _is_privilege_field(ref_field)

    for wr in matching_wr:
        if wr.parse_error or wr.condition_ast is None:
            return False, wr

        if isinstance(wr.condition_ast, LiteralNode) and wr.condition_ast.sort == "Bool" and wr.condition_ast.val is False:
            continue

        is_content_parent_doc = (
            not is_caller_self_ref
            and not is_priv_field
            and not _is_account_or_config_path(norm_ref, wr.path)
        )

        # Evaluate each mutation operation covered by this rule
        mut_ops = [op for op in wr.operations if op in ("create", "update")]
        if not mut_ops and "write" in wr.operations:
            mut_ops = ["create", "update"]

        for op in mut_ops:
            try:
                comp = FirebaseZ3Compiler(
                    wr.wildcards,
                    operation=op,
                    referenced_fields={ref_field} if ref_field else None,
                )
                comp.infer_types(wr.condition_ast)
                pol_z3 = comp.compile(wr.condition_ast)
                solver = z3.Solver()
                for bg in comp.background_constraints:
                    solver.add(bg)
                solver.add(pol_z3 == z3.BoolVal(True))
                _neutralize_attacker_admin_vars(comp, solver)

                owner_vars = _find_owner_vars_for_rule(comp, wr.wildcards, op)

                if lookup_kind == "exists":
                    # Existence checks are compromised only if a non-admin can CREATE the referenced doc
                    if op != "create":
                        continue
                    if solver.check() == z3.sat:
                        return False, wr
                elif ref_field:
                    f_sort = comp.var_sorts.get(
                        f"new_{ref_field}",
                        comp.var_sorts.get(
                            f"doc_{ref_field}",
                            comp.inferred_types.get(
                                f"new_{ref_field}",
                                comp.inferred_types.get(f"doc_{ref_field}", comp.infer_field_sort(ref_field)),
                            ),
                        ),
                    )
                    new_v = comp.get_or_create_var(f"new_{ref_field}", f_sort)
                    doc_v = comp.get_or_create_var(f"doc_{ref_field}", f_sort)

                    if is_neg_field:
                        # Negative restriction/ban/disabled flags:
                        # - On create: creating one's own doc (or setting isBanned = true on signup) is NOT escalation;
                        #   only flag if a non-admin can create ANOTHER user's doc.
                        # - On update: flag if non-admin can clear an existing doc_flag == True (for caller-self/unowned)
                        #   or modify another user's doc.
                        if op == "create":
                            if owner_vars:
                                solver.add(z3.And(*[comp.auth_uid != ov for ov in owner_vars]))
                            else:
                                # No owner binding on create: check if unowned/account doc allows spoofing
                                if not is_content_parent_doc:
                                    if f_sort == "Bool":
                                        solver.add(new_v == z3.BoolVal(False))
                                    else:
                                        solver.add(new_v != z3.StringVal(""))
                                else:
                                    continue
                        else:
                            if f_sort == "Bool":
                                if not is_caller_self_ref and owner_vars:
                                    # Content/parent doc (e.g. posts.commentsDisabled): test third-party tampering
                                    solver.add(z3.And(*[comp.auth_uid != ov for ov in owner_vars], new_v != doc_v))
                                elif owner_vars:
                                    # Caller-self doc (e.g. users.isBanned): clearing own ban OR touching another user's doc
                                    clear_self_ban = z3.And(doc_v == z3.BoolVal(True), new_v == z3.BoolVal(False))
                                    modify_other = z3.And(z3.And(*[comp.auth_uid != ov for ov in owner_vars]), new_v != doc_v)
                                    solver.add(z3.Or(clear_self_ban, modify_other))
                                else:
                                    solver.add(z3.And(doc_v == z3.BoolVal(True), new_v == z3.BoolVal(False)))
                            else:
                                if not is_caller_self_ref and owner_vars:
                                    solver.add(z3.And(*[comp.auth_uid != ov for ov in owner_vars], new_v != doc_v))
                                else:
                                    solver.add(new_v != doc_v)

                    elif is_content_parent_doc:
                        # Content/parent doc (e.g. posts/$(postId), flashes/$(flashId), chats/$(chatId)):
                        # Test whether a non-owner/non-member third party can tamper or spoof ownership.
                        if op == "create":
                            new_in_vars = [
                                comp.variables[vn]
                                for vn in comp.variables
                                if vn.startswith("in_auth_uid_in_new_") and comp.var_sorts.get(vn) == "Bool"
                            ]
                            if owner_vars:
                                solver.add(z3.And(*[comp.auth_uid != ov for ov in owner_vars]))
                            elif new_in_vars:
                                solver.add(z3.And(*[iv == z3.BoolVal(False) for iv in new_in_vars]))
                            else:
                                if f_sort == "Bool":
                                    solver.add(new_v == z3.BoolVal(True))
                                elif f_sort == "Int":
                                    solver.add(new_v > z3.IntVal(0))
                                else:
                                    solver.add(new_v != z3.StringVal(""))
                        else:
                            # If every OR branch of wr either blocks third-party writes to ref_field OR is a
                            # bounded self-join membership branch on ref_field, removals/moderation stay protected.
                            branches = _extract_or_branches_ast(wr.condition_ast)
                            branch_unsafe = False
                            for br in branches:
                                if _extract_bounded_self_join_field(br) == ref_field:
                                    continue
                                br_comp = FirebaseZ3Compiler(
                                    wr.wildcards,
                                    operation=op,
                                    referenced_fields={ref_field},
                                )
                                br_comp.infer_types(br)
                                br_pol = br_comp.compile(br)
                                br_solver = z3.Solver()
                                for bg in br_comp.background_constraints:
                                    br_solver.add(bg)
                                br_solver.add(br_pol == z3.BoolVal(True))
                                _neutralize_attacker_admin_vars(br_comp, br_solver)
                                br_owners = _find_owner_vars_for_rule(br_comp, wr.wildcards, op)
                                br_new = br_comp.get_or_create_var(f"new_{ref_field}", f_sort)
                                br_doc = br_comp.get_or_create_var(f"doc_{ref_field}", f_sort)
                                if br_owners:
                                    br_solver.add(z3.And(*[br_comp.auth_uid != ov for ov in br_owners], br_new != br_doc))
                                else:
                                    br_solver.add(br_new != br_doc)
                                if br_solver.check() == z3.sat:
                                    branch_unsafe = True
                                    break
                            if not branch_unsafe:
                                continue
                            if owner_vars:
                                solver.add(z3.And(*[comp.auth_uid != ov for ov in owner_vars], new_v != doc_v))
                            else:
                                solver.add(new_v != doc_v)

                    else:
                        # Privilege/capability field or caller-self / admin / config doc
                        if op == "create":
                            if f_sort == "Bool":
                                solver.add(new_v == z3.BoolVal(True))
                            elif f_sort == "Int":
                                solver.add(new_v > z3.IntVal(0))
                            else:
                                solver.add(new_v != z3.StringVal(""))
                        else:
                            solver.add(new_v != doc_v)

                    if solver.check() == z3.sat:
                        return False, wr
                else:
                    # Whole referenced document lookup without specific field
                    if is_content_parent_doc and owner_vars:
                        solver.add(z3.And(*[comp.auth_uid != ov for ov in owner_vars]))
                    if solver.check() == z3.sat:
                        return False, wr
            except Exception:
                return False, wr

    return True, None


def _extract_or_branches_ast(node: ExprNode, max_branches: int = 48) -> List[ExprNode]:
    """Splits top-level OR disjunctions while distributing outer AND guards across branches."""
    if isinstance(node, BinaryOpNode) and node.op == "||":
        return _extract_or_branches_ast(node.left, max_branches) + _extract_or_branches_ast(node.right, max_branches)
    if isinstance(node, BinaryOpNode) and node.op == "&&":
        lb = _extract_or_branches_ast(node.left, max_branches)
        rb = _extract_or_branches_ast(node.right, max_branches)
        if len(lb) * len(rb) <= max_branches:
            return [BinaryOpNode("&&", l_item, r_item) for l_item in lb for r_item in rb]
    return [node]


def _split_and_conjuncts(node: ExprNode) -> List[ExprNode]:
    """Splits a conjunctive AST node on '&&' without descending into '||' or '!'."""
    if isinstance(node, BinaryOpNode) and node.op == "&&":
        return _split_and_conjuncts(node.left) + _split_and_conjuncts(node.right)
    return [node]


def _is_trusted_admin_predicate(
    node: ExprNode,
    trusted_field_refs: Set[str],
    trusted_paths: Set[str],
    include_capabilities: bool = False,
) -> bool:
    """Checks whether an AST predicate represents an admin/moderator check backed by JWT or trusted Firestore docs."""
    # Unwrap outer auth != null wrapper: (request.auth != null && adminBranch)
    if isinstance(node, BinaryOpNode) and node.op == "&&":
        if (
            isinstance(node.left, BinaryOpNode)
            and node.left.op == "!="
            and isinstance(node.left.left, MemberNode)
            and node.left.left.full_name() == "request.auth"
            and isinstance(node.left.right, LiteralNode)
            and node.left.right.sort == "Null"
        ):
            return _is_trusted_admin_predicate(
                node.right, trusted_field_refs, trusted_paths, include_capabilities=include_capabilities
            )
        if (
            isinstance(node.right, BinaryOpNode)
            and node.right.op == "!="
            and isinstance(node.right.left, MemberNode)
            and node.right.left.full_name() == "request.auth"
            and isinstance(node.right.right, LiteralNode)
            and node.right.right.sort == "Null"
        ):
            return _is_trusted_admin_predicate(
                node.left, trusted_field_refs, trusted_paths, include_capabilities=include_capabilities
            )

    if isinstance(node, UnaryOpNode) and node.op == "!":
        return False

    expr_str = expr_to_firestore_str(node)
    expr_lower = expr_str.lower()
    is_admin_like = any(
        kw in expr_lower for kw in ("admin", "moderator", "staff", "super", "role", "perm")
    )
    if not is_admin_like and include_capabilities:
        cap_matches = re.findall(r"\b(can(?:[A-Z][a-zA-Z0-9_]*|_[a-zA-Z0-9_]+))\b", expr_str)
        if any(any(mk in cm.lower() for mk in _MOD_CAPABILITY_KEYWORDS) for cm in cap_matches):
            is_admin_like = True
    if not is_admin_like:
        return False

    # 1. Token claim checks (JWT)
    if "request.auth.token." in expr_lower:
        return True

    # 2. Firestore get(...) or exists(...) checks verified TRUSTED in Cross-Resource Trust Graph
    lookups = _collect_external_lookups(node)
    if not lookups:
        return False

    for lkind, raw_p, ref_field, _ in lookups:
        if _is_negative_restriction_field(ref_field):
            return False
        norm_p = _normalize_ref_path(raw_p)
        key = f"{norm_p}:{ref_field or '*'}"
        if key not in trusted_field_refs and norm_p not in trusted_paths:
            return False
    return True


def _extract_trusted_admin_and_mod_branches(
    cond_ast: Optional[ExprNode], trusted_field_refs: Set[str], trusted_paths: Set[str]
) -> Tuple[List[ExprNode], List[ExprNode]]:
    """Extracts verified admin branches (Law 2 & 4) and verified moderator/capability branches (Law 2)."""
    if cond_ast is None:
        return [], []
    admin_branches: List[ExprNode] = []
    mod_branches: List[ExprNode] = []

    def _collect_positive_trusted(node: ExprNode) -> None:
        """Recursively traverses non-negated && / || structures to find verified admin/mod predicates."""
        if isinstance(node, UnaryOpNode) and node.op == "!":
            return
        if isinstance(node, BinaryOpNode) and node.op in ("&&", "||"):
            _collect_positive_trusted(node.left)
            _collect_positive_trusted(node.right)
            return
        if _is_trusted_admin_predicate(node, trusted_field_refs, trusted_paths, include_capabilities=False):
            admin_branches.append(node)
        elif _is_trusted_admin_predicate(node, trusted_field_refs, trusted_paths, include_capabilities=True):
            mod_branches.append(node)

    _collect_positive_trusted(cond_ast)

    def _dedup(nodes: List[ExprNode]) -> List[ExprNode]:
        seen: Set[str] = set()
        unique: List[ExprNode] = []
        for b in nodes:
            s = expr_to_firestore_str(b)
            if s not in seen:
                seen.add(s)
                unique.append(b)
        return unique

    return _dedup(admin_branches), _dedup(mod_branches)


def _extract_trusted_admin_branches(
    cond_ast: Optional[ExprNode], trusted_field_refs: Set[str], trusted_paths: Set[str]
) -> List[ExprNode]:
    """Backward-compatible wrapper returning verified admin OR-branches from a rule's inlined AST."""
    admin_b, _ = _extract_trusted_admin_and_mod_branches(cond_ast, trusted_field_refs, trusted_paths)
    return admin_b


def analyze_cross_resource_trust(
    allow_rules: List[AllowRule], file_path: str = ""
) -> TrustGraphInfo:
    """Analyzes cross-resource get()/exists() dependencies across all rules and inlined helper functions."""
    trusted_paths: Set[str] = set()
    trusted_field_refs: Set[str] = set()
    trust_escalation_targets: List[FirebaseTarget] = []

    write_rules = [
        r for r in allow_rules if any(op in ("write", "create", "update", "delete") for op in r.operations)
    ]

    # Mark explicitly write-locked collections as trusted
    for r in allow_rules:
        if any(op in ("write", "create", "update") for op in r.operations):
            matching_for_p = [
                wr for wr in write_rules
                if wr.path == r.path or match_rule_path_to_target(wr.path, r.path) is not None
            ]
            if all(
                wr.parse_error is None
                and isinstance(wr.condition_ast, LiteralNode)
                and wr.condition_ast.sort == "Bool"
                and wr.condition_ast.val is False
                for wr in matching_for_p
            ):
                trusted_paths.add(r.path)

    grouped_escalations: Dict[Tuple[str, str], Dict[str, Any]] = {}
    escalation_order: List[Tuple[str, str]] = []
    ref_prot_cache: Dict[Tuple[str, Optional[str], str], Tuple[bool, Optional[AllowRule]]] = {}

    for r in allow_rules:
        if r.parse_error or r.condition_ast is None:
            continue
        lookups = _collect_external_lookups(r.condition_ast)
        for lkind, raw_p, ref_field, lookup_node in lookups:
            norm_ref = _normalize_ref_path(raw_p)
            ref_key = f"{norm_ref}:{ref_field or '*'}"

            cache_key = (norm_ref, ref_field, lkind)
            if cache_key not in ref_prot_cache:
                ref_prot_cache[cache_key] = _is_ref_write_protected(norm_ref, ref_field, lkind, write_rules)
            is_protected, vuln_wr = ref_prot_cache[cache_key]
            if not is_protected and _is_numeric_self_quota_lookup(r, norm_ref, ref_field, lookup_node, write_rules):
                # Numeric self-quota/counter check on caller's own doc (not cross-user escalation;
                # intentionally not added to trusted_field_refs so it can never be mistaken for an admin predicate).
                continue
            if is_protected:
                trusted_field_refs.add(ref_key)
                if ref_field is None:
                    trusted_paths.add(norm_ref)
            else:
                target_vuln_path = vuln_wr.path if vuln_wr else norm_ref
                esc_key = (target_vuln_path, ref_field or "*")
                if esc_key not in grouped_escalations:
                    escalation_order.append(esc_key)
                    grouped_escalations[esc_key] = {
                        "target_vuln_path": target_vuln_path,
                        "norm_ref": norm_ref,
                        "ref_field": ref_field,
                        "vuln_wr": vuln_wr,
                        "sample_rule": r,
                        "caller_paths": [r.path],
                    }
                else:
                    if r.path not in grouped_escalations[esc_key]["caller_paths"]:
                        grouped_escalations[esc_key]["caller_paths"].append(r.path)

    for esc_key in escalation_order:
        entry = grouped_escalations[esc_key]
        target_vuln_path = entry["target_vuln_path"]
        norm_ref = entry["norm_ref"]
        ref_field = entry["ref_field"]
        vuln_wr = entry["vuln_wr"]
        sample_rule = entry["sample_rule"]
        caller_paths: List[str] = entry["caller_paths"]

        field_msg = f".{ref_field}" if ref_field else ""
        callers_str = ", ".join(f"'{cp}'" for cp in caller_paths)
        caller_noun = "Rule on" if len(caller_paths) == 1 else "Rules on"
        verb = "trusts" if len(caller_paths) == 1 else "trust"

        trust_escalation_targets.append(
            FirebaseTarget(
                file_path=file_path,
                path=target_vuln_path,
                operation="write",
                rule_sql=sample_rule.condition_raw,
                rule_ast=sample_rule.condition_ast,
                invariant_sql="allow write: if false;",
                invariant_ast=LiteralNode(False, "Bool"),
                wildcards=vuln_wr.wildcards if vuln_wr else [],
                source="AUTO-LAW: indirect_privilege_escalation",
                description=(
                    f"CRITICAL: Indirect Privilege Escalation: {caller_noun} {callers_str} {verb} data from "
                    f"'{norm_ref}{field_msg}', but '{target_vuln_path}' permits non-admin client writes! "
                    f"Attackers can tamper with '{target_vuln_path}{field_msg}' to elevate privileges."
                ),
                status_override="CRITICAL_INDIRECT_PRIVILEGE_ESCALATION",
                override_reason=(
                    f"Cross-resource trust failure on '{target_vuln_path}{field_msg}': trusted by {callers_str}."
                ),
            )
        )

    trusted_branches_by_rule: Dict[int, List[ExprNode]] = {}
    trusted_mod_branches_by_rule: Dict[int, List[ExprNode]] = {}
    for idx, r in enumerate(allow_rules):
        if r.parse_error or r.condition_ast is None:
            continue
        t_admin_branches, t_mod_branches = _extract_trusted_admin_and_mod_branches(
            r.condition_ast, trusted_field_refs, trusted_paths
        )
        if t_admin_branches:
            trusted_branches_by_rule[idx] = t_admin_branches
        if t_mod_branches:
            trusted_mod_branches_by_rule[idx] = t_mod_branches

    return TrustGraphInfo(
        trusted_paths=trusted_paths,
        trusted_field_refs=trusted_field_refs,
        trust_escalation_targets=trust_escalation_targets,
        trusted_branches_by_rule=trusted_branches_by_rule,
        trusted_mod_branches_by_rule=trusted_mod_branches_by_rule,
    )


def parse_firestore_rules_with_context(
    content: str, file_path: str = "", include_trust: bool = True
) -> Tuple[
    List[FirebaseTarget],
    List[Tuple[str, List[str]]],
    List[AllowRule],
    Dict[str, HelperFunction],
    TrustGraphInfo,
]:
    """Full parser returning (explicit_targets, discovered, allow_rules, functions, trust_graph)."""
    functions = parse_firestore_functions(content)
    allow_rules: List[AllowRule] = []
    invariants: List[InvariantAnnotation] = []

    service_type = "storage" if "service firebase.storage" in content else "firestore"

    text = re.sub(r"/\*[\s\S]*?\*/", "", content)
    pos = 0
    path_stack: List[str] = []
    scope_stack: List[Tuple[str, str]] = []
    pending_invariant: Optional[Tuple[Optional[str], str]] = None

    while pos < len(text):
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            break

        # Line comment check
        if text[pos : pos + 2] == "//":
            line_end = text.find("\n", pos)
            if line_end == -1:
                line_end = len(text)
            comment_line = text[pos:line_end].strip()
            inv_m = re.match(r"^//\s*INVARIANT(?:\s*\[([a-zA-Z, ]+)\])?:\s*(.+)$", comment_line, re.IGNORECASE)
            if inv_m:
                op_group = inv_m.group(1)
                op = op_group.strip().lower() if op_group else None
                expr_str = inv_m.group(2).strip()
                pending_invariant = (op, expr_str)
            pos = line_end
            continue

        # Service declaration
        m_svc = re.match(r"^service\s+([^;{]+)\{", text[pos:])
        if m_svc:
            scope_stack.append(("SERVICE", ""))
            pos += m_svc.end()
            continue

        # Match declaration
        if text[pos : pos + 5] == "match" and (pos + 5 == len(text) or text[pos + 5].isspace()):
            path, end_pos = extract_match_path(text, pos)
            path_stack.append(path)
            scope_stack.append(("MATCH", path))
            pos = end_pos

            if pending_invariant:
                current_full_path = clean_display_path("/".join(path_stack))
                op, expr_str = pending_invariant
                try:
                    inv_ast = ExprParser(tokenize_expr(expr_str)).parse()
                    helper_err = check_inlined_helper_errors(inv_ast, functions)
                    if helper_err:
                        invariants.append(InvariantAnnotation(current_full_path, op, expr_str, None, parse_error=helper_err))
                    else:
                        inv_ast = inline_functions(inv_ast, functions)
                        invariants.append(InvariantAnnotation(current_full_path, op, expr_str, inv_ast))
                except Exception as e:
                    invariants.append(InvariantAnnotation(current_full_path, op, expr_str, None, parse_error=str(e)))
                pending_invariant = None
            continue

        # Function definition (skip body using balanced braces)
        m_func = re.match(r"^function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]*)\)\s*\{", text[pos:])
        if m_func:
            _, end_pos = extract_balanced_braces(text, pos + m_func.end() - 1)
            pos = end_pos
            continue

        # Allow statement
        scanned_allow = _scan_allow_statement(text, pos)
        if scanned_allow:
            raw_ops_str, cond_str, next_pos = scanned_allow
            raw_ops = [o.strip().lower() for o in raw_ops_str.split(",") if o.strip()]

            parse_err: Optional[str] = None
            cond_ast: Optional[ExprNode] = None
            try:
                parsed_cond = ExprParser(tokenize_expr(cond_str)).parse()
                helper_err = check_inlined_helper_errors(parsed_cond, functions)
                if helper_err:
                    parse_err = helper_err
                else:
                    cond_ast = inline_functions(parsed_cond, functions)
            except Exception as e:
                parse_err = str(e)

            current_full_path = clean_display_path("/".join(path_stack))
            current_wildcards: List[str] = []
            for p in path_stack:
                current_wildcards.extend(extract_wildcards(p))

            # Multi-operation expansion: expand "read" -> "get", "list"; "write" -> "create", "update", "delete"
            expanded_ops: List[str] = []
            for o in raw_ops:
                expanded_ops.extend(OPERATION_EXPANSIONS.get(o, [o]))
            expanded_ops = sorted(list(set(expanded_ops)))

            allow_rules.append(
                AllowRule(
                    path=current_full_path,
                    operations=expanded_ops,
                    condition_raw=cond_str,
                    condition_ast=cond_ast,
                    wildcards=current_wildcards,
                    service_type=service_type,
                    raw_operations=raw_ops,
                    parse_error=parse_err,
                )
            )

            if pending_invariant:
                op, expr_str = pending_invariant
                if not op and expanded_ops:
                    op = raw_ops[0] if raw_ops else expanded_ops[0]
                try:
                    inv_ast = ExprParser(tokenize_expr(expr_str)).parse()
                    helper_err = check_inlined_helper_errors(inv_ast, functions)
                    if helper_err:
                        invariants.append(InvariantAnnotation(current_full_path, op, expr_str, None, parse_error=helper_err))
                    else:
                        inv_ast = inline_functions(inv_ast, functions)
                        invariants.append(InvariantAnnotation(current_full_path, op, expr_str, inv_ast))
                except Exception as e:
                    invariants.append(InvariantAnnotation(current_full_path, op, expr_str, None, parse_error=str(e)))
                pending_invariant = None

            pos = next_pos
            continue

        # Closing brace
        if text[pos] == "}":
            if scope_stack:
                s_type, _ = scope_stack.pop()
                if s_type == "MATCH" and path_stack:
                    path_stack.pop()
            pos += 1
            continue

        if text[pos] == "{":
            scope_stack.append(("OTHER", ""))
            pos += 1
            continue

        m_stmt = re.match(r"^rules_version\s*=\s*[^;]+;", text[pos:])
        if m_stmt:
            pos += m_stmt.end()
            continue

        pos += 1

    discovered = [(r.path, r.raw_operations or r.operations) for r in allow_rules]

    # Build Cross-Resource Trust Graph across inlined rules
    trust_graph = (
        analyze_cross_resource_trust(allow_rules, file_path=file_path)
        if include_trust
        else TrustGraphInfo()
    )

    allow_zero_multi = _parse_rules_version(content) != "1"

    # Map explicit // INVARIANT annotations cleanly (OR-combining overlapping covering rules)
    explicit_targets: List[FirebaseTarget] = []
    for inv in invariants:
        inv_op = (inv.operation or "").lower().strip()
        if not inv_op:
            exact_for_inv = [r for r in allow_rules if r.path == inv.path]
            if exact_for_inv:
                inv_op = exact_for_inv[0].raw_operations[0] if exact_for_inv[0].raw_operations else exact_for_inv[0].operations[0]

        matched_pairs = _match_overlapping_rules(
            inv.path,
            inv_op,
            allow_rules,
            allow_zero_multi=allow_zero_multi,
            allow_single_same_path_fallback=True,
        )
        matching_rules = [r for r, _ in matched_pairs]
        if not matching_rules:
            continue

        target_op = inv_op or (matching_rules[0].raw_operations[0] if matching_rules[0].raw_operations else matching_rules[0].operations[0])

        parse_issues = [r.parse_error for r in matching_rules if r.parse_error]
        if inv.parse_error:
            parse_issues.append(inv.parse_error)

        if parse_issues or any(r.condition_ast is None for r in matching_rules) or inv.expression_ast is None:
            _, combined_raw_sql, all_wildcards = _combine_matched_rule_asts(inv.path, matched_pairs)
            explicit_targets.append(
                FirebaseTarget(
                    file_path=file_path,
                    path=inv.path,
                    operation=target_op,
                    raw_operation=target_op,
                    rule_sql=combined_raw_sql,
                    rule_ast=None,
                    invariant_sql=inv.expression_raw,
                    invariant_ast=None,
                    wildcards=all_wildcards,
                    source="EXPLICIT",
                    description="Explicit // INVARIANT comment from rules file",
                    service_type=matching_rules[0].service_type,
                    status_override="UNVERIFIED",
                    override_reason="; ".join(parse_issues) or "Unsupported Firestore syntax",
                    parse_error="; ".join(parse_issues),
                )
            )
            continue

        combined_ast, combined_raw_sql, all_wildcards = _combine_matched_rule_asts(inv.path, matched_pairs)

        explicit_targets.append(
            FirebaseTarget(
                file_path=file_path,
                path=inv.path,
                operation=target_op,
                raw_operation=target_op,
                rule_sql=combined_raw_sql,
                rule_ast=combined_ast,
                invariant_sql=inv.expression_raw,
                invariant_ast=inv.expression_ast,
                wildcards=all_wildcards,
                source="EXPLICIT",
                description="Explicit // INVARIANT comment from rules file",
                service_type=matching_rules[0].service_type,
            )
        )

    return explicit_targets, discovered, allow_rules, functions, trust_graph


def parse_firestore_rules_full(
    content: str, file_path: str = "", include_trust: bool = True
) -> Tuple[List[FirebaseTarget], List[Tuple[str, List[str]]], List[AllowRule]]:
    """Parses Firestore/Storage rules content into verification targets, discovered rules, and allow rule ASTs.

    Note: Preserves 3-tuple signature; if no explicit invariants exist, includes Cross-Resource Trust escalations
    for backward compatibility with direct callers.
    """
    explicit_targets, discovered, allow_rules, _, trust_graph = parse_firestore_rules_with_context(
        content, file_path=file_path, include_trust=include_trust
    )
    targets = list(explicit_targets) if explicit_targets else list(trust_graph.trust_escalation_targets)
    return targets, discovered, allow_rules


def parse_firestore_rules(content: str, file_path: str = "") -> Tuple[List[FirebaseTarget], List[Tuple[str, List[str]]]]:
    """Backward-compatible helper returning (explicit_targets, discovered)."""
    explicit_targets, discovered, _, _, _ = parse_firestore_rules_with_context(
        content, file_path=file_path, include_trust=False
    )
    return explicit_targets, discovered


# ---------------------------------------------------------------------------
# Z3 SMT Compiler for Firestore Expressions
# ---------------------------------------------------------------------------

class FirebaseZ3Compiler:
    """Translates Firestore AST expressions and SMT immutability constraints into Z3 formulas."""

    def __init__(
        self,
        wildcards: Optional[List[str]] = None,
        operation: str = "read",
        referenced_fields: Optional[Set[str]] = None,
    ):
        self.wildcards = wildcards or []
        self.operation = operation
        self.variables: Dict[str, z3.ExprRef] = {}
        self.var_sorts: Dict[str, str] = {}
        self.inferred_types: Dict[str, str] = {}
        self.null_guards: Dict[str, z3.BoolRef] = {}
        self.background_constraints: List[z3.ExprRef] = []
        self.monitored_fields: Set[str] = set(MONITORED_SECURITY_FIELDS) | set(referenced_fields or set())
        self.changed_vars_registered: Set[str] = set()
        self.present_vars_registered: Set[Tuple[str, str]] = set()
        self.hash_functions: Dict[Tuple[str, Tuple[str, ...]], Tuple[z3.FuncDeclRef, List[z3.FuncDeclRef]]] = {}
        self._create_axioms_applied = False

        # 1. Register path wildcards as non-empty Strings
        for w in self.wildcards:
            var_name = f"path_{w}"
            self.get_or_create_var(var_name, "String")
            self.background_constraints.append(
                self.variables[var_name] != z3.StringVal("")
            )

        # 2. Register Firebase Auth variables
        self.auth_is_auth = self.get_or_create_var("auth_is_authenticated", "Bool")
        self.auth_uid = self.get_or_create_var("auth_uid", "String")

        # Crucial background axioms: unauthenticated callers have empty UID; authenticated callers have non-empty UID
        self.background_constraints.append(
            z3.Implies(z3.Not(self.auth_is_auth), self.auth_uid == z3.StringVal(""))
        )
        self.background_constraints.append(
            z3.Implies(self.auth_is_auth, self.auth_uid != z3.StringVal(""))
        )

    def _collect_ast_fields(self, node: Optional[ExprNode]) -> None:
        """Dynamically collects all doc/new field names referenced in rule + invariant ASTs."""
        if node is None:
            return
        if isinstance(node, MemberNode):
            fn = node.full_name()
            for prefix in ("resource.data.", "doc.", "request.resource.data.", "new."):
                if fn.startswith(prefix):
                    top_field = fn[len(prefix) :].replace(".", "_")
                    if top_field:
                        self.monitored_fields.add(top_field)
        elif isinstance(node, IndexNode):
            if isinstance(node.key, LiteralNode) and isinstance(node.key.val, str):
                pref_kind, _ = self._extract_doc_ref_prefix(node.obj)
                if pref_kind in ("doc", "new"):
                    self.monitored_fields.add(node.key.val)
        elif isinstance(node, MethodCallNode):
            if node.method_name == "get" and node.args:
                pref_kind, _ = self._extract_doc_ref_prefix(node.obj)
                if pref_kind in ("doc", "new"):
                    f_arg = node.args[0]
                    if isinstance(f_arg, LiteralNode) and isinstance(f_arg.val, str):
                        self.monitored_fields.add(f_arg.val)
                    elif isinstance(f_arg, ListNode) and f_arg.elements:
                        joined = "_".join(str(e.val) if isinstance(e, LiteralNode) else expr_to_firestore_str(e) for e in f_arg.elements)
                        if joined:
                            self.monitored_fields.add(re.sub(r"[^a-zA-Z0-9_]+", "_", joined).strip("_"))
            elif node.method_name in ("hasOnly", "hasAny", "hasAll") and node.args and isinstance(node.args[0], ListNode):
                m_target, _ = self._classify_membership_target(node.obj)
                if m_target in ("diff_affected", "new_keys", "doc_keys"):
                    for el in node.args[0].elements:
                        if isinstance(el, LiteralNode) and isinstance(el.val, str):
                            self.monitored_fields.add(el.val)

        for attr in ("obj", "expr", "left", "right", "cond", "true_expr", "false_expr", "key"):
            child = getattr(node, attr, None)
            if isinstance(child, ExprNode):
                self._collect_ast_fields(child)
        for child_list_attr in ("args", "elements"):
            clist = getattr(node, child_list_attr, None)
            if clist:
                for c in clist:
                    if isinstance(c, ExprNode):
                        self._collect_ast_fields(c)

    def _apply_create_axioms(self) -> None:
        """On create operations, existing resource.data fields do not exist yet."""
        if self.operation != "create" or self._create_axioms_applied:
            return
        self._create_axioms_applied = True
        for f in sorted(self.monitored_fields):
            vname = f"doc_{f}"
            f_sort = self.inferred_types.get(vname, self.var_sorts.get(vname, self.infer_field_sort(f)))
            doc_var = self.get_or_create_var(vname, f_sort)
            has_doc = self.get_or_create_var(f"doc_has_{f}", "Bool")
            self.background_constraints.append(has_doc == z3.BoolVal(False))
            if f_sort == "Int":
                self.background_constraints.append(doc_var == z3.IntVal(0))
            elif f_sort == "Real":
                self.background_constraints.append(doc_var == z3.RealVal(0))
            elif f_sort == "Bool":
                self.background_constraints.append(doc_var == z3.BoolVal(False))
            else:
                self.background_constraints.append(doc_var == z3.StringVal(""))

    def _extract_doc_ref_prefix(self, obj_node: ExprNode) -> Tuple[str, str]:
        """Identifies whether an object expression is current resource.data, request.resource.data, or an external get(...) doc."""
        if isinstance(obj_node, VarNode):
            if obj_node.name == "doc":
                return "doc", "doc_"
            if obj_node.name == "new":
                return "new", "new_"

        if isinstance(obj_node, MemberNode):
            fn = obj_node.full_name()
            if fn == "resource.data":
                return "doc", "doc_"
            if fn == "request.resource.data":
                return "new", "new_"
            if obj_node.field == "data" and isinstance(obj_node.obj, CallNode) and obj_node.obj.func_name == "get":
                raw_p = expr_to_firestore_str(obj_node.obj.args[0]) if obj_node.obj.args else "path"
                norm_p = _normalize_ref_path(raw_p).strip("/")
                clean_p = re.sub(r"[^a-zA-Z0-9]+", "_", norm_p).strip("_") or "doc"
                return "ref", f"ref_{clean_p}_"

        if isinstance(obj_node, CallNode) and obj_node.func_name == "get":
            raw_p = expr_to_firestore_str(obj_node.args[0]) if obj_node.args else "path"
            norm_p = _normalize_ref_path(raw_p).strip("/")
            clean_p = re.sub(r"[^a-zA-Z0-9]+", "_", norm_p).strip("_") or "doc"
            return "ref", f"ref_{clean_p}_"

        return "other", ""

    def _classify_membership_target(self, obj_node: ExprNode) -> Tuple[str, str]:
        """Distinguishes diff().affectedKeys(), .keys() on doc/new, and ordinary array fields."""
        if isinstance(obj_node, MethodCallNode) and obj_node.method_name in ("affectedKeys", "changedKeys"):
            if isinstance(obj_node.obj, MethodCallNode) and obj_node.obj.method_name == "diff":
                return "diff_affected", "diff"
            return "diff_affected", "diff"
        if isinstance(obj_node, MethodCallNode) and obj_node.method_name == "keys":
            kind, pref = self._extract_doc_ref_prefix(obj_node.obj)
            if kind == "new":
                return "new_keys", "new"
            if kind == "doc":
                return "doc_keys", "doc"
            if kind == "ref":
                return "ref_keys", pref
        norm_obj, _ = self.normalize_var_name(obj_node)
        return "generic_list", norm_obj

    def _resolve_field_sort(self, var_name: str, field_key: str) -> str:
        return self.inferred_types.get(var_name, self.var_sorts.get(var_name, self.infer_field_sort(field_key)))

    def _get_changed_var(self, field_name: str) -> z3.BoolRef:
        """Per-field boolean tracking whether field is modified in diff().affectedKeys()."""
        v = self.get_or_create_var(f"changed_{field_name}", "Bool")
        if field_name not in self.changed_vars_registered:
            self.changed_vars_registered.add(field_name)
            f_sort = self.inferred_types.get(
                f"new_{field_name}",
                self.inferred_types.get(f"doc_{field_name}", self.infer_field_sort(field_name)),
            )
            new_v = self.get_or_create_var(f"new_{field_name}", f_sort)
            doc_v = self.get_or_create_var(f"doc_{field_name}", f_sort)
            self.background_constraints.append(z3.Implies(z3.Not(v), new_v == doc_v))
            self.background_constraints.append(z3.Implies(new_v != doc_v, v))
        return v  # type: ignore[return-value]

    def _get_present_var(self, prefix_kind: str, field_name: str) -> z3.BoolRef:
        """Per-field boolean tracking whether key is present in request.resource.data or resource.data."""
        assert prefix_kind in ("new", "doc")
        v = self.get_or_create_var(f"{prefix_kind}_has_{field_name}", "Bool")
        key = (prefix_kind, field_name)
        if key not in self.present_vars_registered:
            self.present_vars_registered.add(key)
            val_name = f"{prefix_kind}_{field_name}"
            f_sort = self.inferred_types.get(val_name, self.infer_field_sort(field_name))
            val_v = self.get_or_create_var(val_name, f_sort)
            if f_sort == "Bool":
                self.background_constraints.append(z3.Implies(z3.Not(v), val_v == z3.BoolVal(False)))
            elif f_sort == "Int":
                self.background_constraints.append(z3.Implies(z3.Not(v), val_v == z3.IntVal(0)))
            elif f_sort == "Real":
                self.background_constraints.append(z3.Implies(z3.Not(v), val_v == z3.RealVal(0)))
            else:
                self.background_constraints.append(z3.Implies(z3.Not(v), val_v == z3.StringVal("")))
        return v  # type: ignore[return-value]

    def infer_field_sort(self, field_name: str) -> str:
        """Determines Z3 sort for a document field when no explicit literal default is present."""
        fl = field_name.lower()
        if fl.startswith("is_") or fl.startswith("has_") or (
            fl.startswith("is") and len(fl) > 2 and field_name[2:3].isupper()
        ) or (
            fl.startswith("has") and len(fl) > 3 and field_name[3:4].isupper()
        ) or any(b in fl for b in ("admin", "banned", "can_", "requires_", "public", "verified", "enabled", "active", "deleted", "disabled")):
            return "Bool"
        if any(it in fl for it in ("balance", "wallet", "credit", "count", "size", "votes", "views", "likes", "points", "limit", "amount")):
            return "Int"
        return "String"

    def get_or_create_var(self, name: str, sort_name: str) -> z3.ExprRef:
        if name in self.variables:
            existing_sort = self.var_sorts.get(name)
            if existing_sort and existing_sort != sort_name:
                if {existing_sort, sort_name} == {"Int", "Real"}:
                    return self.variables[name]
                raise FirestoreUnsupportedSyntaxError(
                    f"Sort conflict on symbolic variable '{name}': {existing_sort} vs {sort_name}"
                )
            return self.variables[name]

        if sort_name == "Int":
            var = z3.Int(name)
        elif sort_name == "Real":
            var = z3.Real(name)
        elif sort_name == "Bool":
            var = z3.Bool(name)
        else:
            var = z3.String(name)

        self.variables[name] = var
        self.var_sorts[name] = sort_name
        return var

    def get_or_create_null_guard(self, var_name: str) -> z3.BoolRef:
        guard_name = f"{var_name}_is_null"
        if guard_name not in self.null_guards:
            self.null_guards[guard_name] = z3.Bool(guard_name)
            self.variables[guard_name] = self.null_guards[guard_name]
            self.var_sorts[guard_name] = "Bool"
        return self.null_guards[guard_name]

    def _get_field_arg_key(self, field_arg: ExprNode) -> str:
        if isinstance(field_arg, LiteralNode):
            raw = str(field_arg.val)
        elif isinstance(field_arg, ListNode):
            raw = "_".join(
                str(e.val) if isinstance(e, LiteralNode) else expr_to_firestore_str(e)
                for e in field_arg.elements
            )
        else:
            raw = expr_to_firestore_str(field_arg)
        return re.sub(r"[^a-zA-Z0-9_]+", "_", raw).strip("_") or "field"

    def normalize_var_name(self, node: ExprNode) -> Tuple[str, Optional[str]]:
        """Maps Firestore variable AST representations to unified symbolic names and sorts."""
        h_info = _unwrap_hash_expr(node)
        if h_info is not None:
            algo_name, h_args = h_info
            arg_sig = "_".join(self.normalize_var_name(a)[0] for a in h_args)[:48]
            return (f"{algo_name}_{arg_sig}" if arg_sig else algo_name), "String"

        if isinstance(node, LiteralNode):
            clean = re.sub(r"[^a-zA-Z0-9_]+", "_", str(node.val)).strip("_") or "lit"
            return clean, node.sort

        if isinstance(node, VarNode):
            name = node.name
            if name in self.wildcards:
                return f"path_{name}", "String"
            if name.startswith(("doc_", "new_", "path_", "ref_")):
                return name, None
            return name, None

        if isinstance(node, MemberNode):
            # External doc lookup: get(/path).data.field
            pref_kind, pref = self._extract_doc_ref_prefix(node.obj)
            if pref_kind == "ref":
                safe_f = re.sub(r"[^a-zA-Z0-9_]+", "_", node.field).strip("_")
                return f"{pref}{safe_f}", self.infer_field_sort(safe_f)

            fn = node.full_name()
            if fn == "request.auth.uid":
                return "auth_uid", "String"
            if fn.startswith("request.auth.token."):
                claim = re.sub(r"[^a-zA-Z0-9_]+", "_", fn[len("request.auth.token.") :]).strip("_")
                is_bool_claim = claim.lower() in ("admin", "isadmin", "is_admin", "superadmin", "issuperadmin", "moderator", "email_verified") or "admin" in claim.lower()
                return f"auth_token_{claim}", "Bool" if is_bool_claim else "String"
            if fn.startswith("resource.data."):
                field_key = re.sub(r"[^a-zA-Z0-9_]+", "_", fn[len("resource.data.") :]).strip("_")
                return f"doc_{field_key}", self.infer_field_sort(field_key)
            if fn.startswith("doc."):
                field_key = re.sub(r"[^a-zA-Z0-9_]+", "_", fn[len("doc.") :]).strip("_")
                return f"doc_{field_key}", self.infer_field_sort(field_key)
            if fn.startswith("request.resource.data."):
                field_key = re.sub(r"[^a-zA-Z0-9_]+", "_", fn[len("request.resource.data.") :]).strip("_")
                return f"new_{field_key}", self.infer_field_sort(field_key)
            if fn.startswith("new."):
                field_key = re.sub(r"[^a-zA-Z0-9_]+", "_", fn[len("new.") :]).strip("_")
                return f"new_{field_key}", self.infer_field_sort(field_key)

            # Storage properties
            if fn == "resource.size":
                return "storage_doc_size", "Int"
            if fn == "request.resource.size":
                return "storage_new_size", "Int"
            if fn == "resource.contentType":
                return "storage_doc_content_type", "String"
            if fn == "request.resource.contentType":
                return "storage_new_content_type", "String"

            clean_fn = re.sub(r"[^a-zA-Z0-9_]+", "_", fn).strip("_")
            return clean_fn, None

        if isinstance(node, IndexNode):
            if isinstance(node.key, LiteralNode) and isinstance(node.key.val, str):
                pref_kind, pref = self._extract_doc_ref_prefix(node.obj)
                if pref_kind in ("doc", "new", "ref"):
                    safe_k = re.sub(r"[^a-zA-Z0-9_]+", "_", node.key.val).strip("_")
                    return f"{pref}{safe_k}", self.infer_field_sort(safe_k)
            obj_name, _ = self.normalize_var_name(node.obj)
            key_name, _ = self.normalize_var_name(node.key)
            return f"{obj_name}_at_{key_name}", None

        if isinstance(node, MethodCallNode):
            if node.method_name == "get" and node.args:
                field_key = self._get_field_arg_key(node.args[0])
                pref_kind, pref = self._extract_doc_ref_prefix(node.obj)
                var_name = f"{pref}{field_key}" if pref else f"{self.normalize_var_name(node.obj)[0]}_{field_key}"
                # Default argument sort has STRICT priority over infer_field_sort!
                suggested: Optional[str] = None
                if len(node.args) >= 2 and not (isinstance(node.args[1], LiteralNode) and node.args[1].sort == "Null"):
                    suggested = self._determine_node_type(node.args[1])
                if not suggested:
                    suggested = self.infer_field_sort(field_key)
                return var_name, suggested
            if node.method_name == "size":
                norm_obj, _ = self.normalize_var_name(node.obj)
                return f"{norm_obj}_size", "Int"
            if node.method_name in ("hasAny", "hasOnly", "hasAll", "matches", "startsWith", "endsWith", "contains"):
                norm_obj, _ = self.normalize_var_name(node.obj)
                return f"{norm_obj}_{node.method_name}", "Bool"
            if node.method_name in ("trim", "lower", "upper", "toLower", "toUpper"):
                norm_obj, _ = self.normalize_var_name(node.obj)
                return f"{norm_obj}_{node.method_name}", "String"
            norm_obj, _ = self.normalize_var_name(node.obj)
            return f"{norm_obj}_{node.method_name}", None

        if isinstance(node, TypeCheckNode):
            inner_norm, _ = self.normalize_var_name(node.expr)
            return f"is_{node.target_type}_{inner_norm}", "Bool"

        if isinstance(node, CallNode):
            clean_func = re.sub(r"[^a-zA-Z0-9]+", "_", node.func_name).strip("_")
            if node.func_name in ("exists", "get"):
                arg_repr = expr_to_firestore_str(node.args[0]) if node.args else "path"
                norm_p = _normalize_ref_path(arg_repr).strip("/")
                norm_arg = re.sub(r"[^a-zA-Z0-9]+", "_", norm_p).strip("_") or "path"
                return f"{node.func_name}_{norm_arg}", "Bool" if node.func_name == "exists" else None
            return f"call_{clean_func}", None

        return re.sub(r"[^a-zA-Z0-9_]+", "_", expr_to_firestore_str(node)).strip("_") or "expr", None

    def _determine_node_type(self, node: ExprNode) -> Optional[str]:
        if _unwrap_hash_expr(node) is not None:
            return "String"
        if isinstance(node, LiteralNode):
            return node.sort
        if isinstance(node, MapNode):
            return "String"
        if isinstance(node, TernaryNode):
            tt = self._determine_node_type(node.true_expr)
            ft = self._determine_node_type(node.false_expr)
            if tt == "Null" and ft and ft != "Null":
                return ft
            if ft == "Null" and tt and tt != "Null":
                return tt
            if tt and tt != "Null":
                return tt
            return ft
        if isinstance(node, TypeCheckNode):
            return "Bool"
        if isinstance(node, UnaryOpNode):
            return "Bool" if node.op == "!" else self._determine_node_type(node.expr) or "Int"
        if isinstance(node, BinaryOpNode):
            if node.op in ("&&", "||", "==", "!=", "<", "<=", ">", ">=", "in"):
                return "Bool"
            if node.op == "+":
                lt = self._determine_node_type(node.left)
                rt = self._determine_node_type(node.right)
                if "String" in (lt, rt):
                    return "String"
                return "Real" if "Real" in (lt, rt) else "Int"
            if node.op in ("-", "*", "/"):
                lt = self._determine_node_type(node.left)
                rt = self._determine_node_type(node.right)
                return "Real" if "Real" in (lt, rt) else "Int"
        if isinstance(node, MethodCallNode) and node.method_name == "get" and len(node.args) >= 2:
            if not (isinstance(node.args[1], LiteralNode) and node.args[1].sort == "Null"):
                dt = self._determine_node_type(node.args[1])
                if dt and dt != "Null":
                    return dt
        norm_name, suggested = self.normalize_var_name(node)
        if norm_name in self.inferred_types:
            return self.inferred_types[norm_name]
        return suggested

    def infer_types(self, *roots: ExprNode) -> None:
        """Collects referenced document fields, propagates sort inferences, and applies create axioms."""
        for root in roots:
            self._collect_ast_fields(root)
        for _ in range(3):
            for root in roots:
                self._infer_node(root)
        self._apply_create_axioms()

    def _infer_node(self, node: ExprNode) -> None:
        if node is None:
            return

        if isinstance(node, BinaryOpNode):
            left, right = node.left, node.right
            self._infer_node(left)
            self._infer_node(right)

            l_name, _ = self.normalize_var_name(left)
            r_name, _ = self.normalize_var_name(right)
            l_type = self._determine_node_type(left)
            r_type = self._determine_node_type(right)

            if (
                node.op == "+"
                and "String" in (l_type, r_type)
                and "Int" not in (l_type, r_type)
                and "Real" not in (l_type, r_type)
            ):
                if l_name and not isinstance(left, LiteralNode):
                    self.inferred_types.setdefault(l_name, "String")
                if r_name and not isinstance(right, LiteralNode):
                    self.inferred_types.setdefault(r_name, "String")
            elif node.op in ("<", "<=", ">", ">=", "+", "-", "*", "/"):
                num_sort = "Real" if "Real" in (l_type, r_type) else "Int"
                if l_name and not isinstance(left, LiteralNode) and l_name != "auth_uid" and not l_name.startswith("path_"):
                    self.inferred_types[l_name] = num_sort
                if r_name and not isinstance(right, LiteralNode) and r_name != "auth_uid" and not r_name.startswith("path_"):
                    self.inferred_types[r_name] = num_sort
            elif node.op in ("==", "!="):
                if l_name and not isinstance(left, LiteralNode) and r_type and r_type != "Null":
                    self.inferred_types[l_name] = r_type
                elif r_name and not isinstance(right, LiteralNode) and l_type and l_type != "Null":
                    self.inferred_types[r_name] = l_type
            elif node.op == "in" and isinstance(right, ListNode) and right.elements:
                elem_types = {self._determine_node_type(el) for el in right.elements} - {None, "Null"}
                if len(elem_types) == 1 and l_name and not isinstance(left, LiteralNode):
                    self.inferred_types[l_name] = next(iter(elem_types))

        elif isinstance(node, UnaryOpNode):
            self._infer_node(node.expr)
            name, _ = self.normalize_var_name(node.expr)
            if name and node.op == "!" and not isinstance(node.expr, LiteralNode):
                self.inferred_types[name] = "Bool"

        elif isinstance(node, TypeCheckNode):
            self._infer_node(node.expr)
            inner_name, _ = self.normalize_var_name(node.expr)
            if inner_name and not isinstance(node.expr, LiteralNode):
                if node.target_type in ("int", "number"):
                    self.inferred_types.setdefault(inner_name, "Int")
                elif node.target_type == "float":
                    self.inferred_types.setdefault(inner_name, "Real")
                elif node.target_type == "bool":
                    self.inferred_types.setdefault(inner_name, "Bool")
                elif node.target_type == "string":
                    self.inferred_types.setdefault(inner_name, "String")

        elif isinstance(node, MethodCallNode):
            self._infer_node(node.obj)
            for a in node.args:
                self._infer_node(a)
            if node.method_name == "get" and len(node.args) >= 2:
                name, _ = self.normalize_var_name(node)
                if not (isinstance(node.args[1], LiteralNode) and node.args[1].sort == "Null"):
                    def_type = self._determine_node_type(node.args[1])
                    if def_type and def_type != "Null":
                        self.inferred_types[name] = def_type
                        return
            name, suggested = self.normalize_var_name(node)
            if name and suggested:
                self.inferred_types.setdefault(name, suggested)

        elif isinstance(node, TernaryNode):
            self._infer_node(node.cond)
            self._infer_node(node.true_expr)
            self._infer_node(node.false_expr)

        elif isinstance(node, IndexNode):
            self._infer_node(node.obj)
            self._infer_node(node.key)

        elif isinstance(node, CallNode):
            for a in node.args:
                self._infer_node(a)

    def _null_sentinel_for_sort(self, sort: Any) -> z3.ExprRef:
        if sort == z3.BoolSort():
            return z3.Bool("__mathguard_null_bool__")
        if sort == z3.IntSort():
            return z3.Int("__mathguard_null_int__")
        if sort == z3.RealSort():
            return z3.Real("__mathguard_null_real__")
        return z3.StringVal("__mathguard_null__")

    def _align_numeric_pair(self, left_z3: z3.ExprRef, right_z3: z3.ExprRef) -> Tuple[z3.ExprRef, z3.ExprRef]:
        if z3.is_int(left_z3) and z3.is_real(right_z3):
            return z3.ToReal(left_z3), right_z3
        if z3.is_real(left_z3) and z3.is_int(right_z3):
            return left_z3, z3.ToReal(right_z3)
        return left_z3, right_z3

    def _safe_eq(self, left_z3: z3.ExprRef, right_z3: z3.ExprRef, is_neq: bool = False) -> z3.ExprRef:
        left_z3, right_z3 = self._align_numeric_pair(left_z3, right_z3)
        if left_z3.sort() != right_z3.sort():
            raise FirestoreUnsupportedSyntaxError(
                f"Cannot compare incompatible Z3 sorts: {left_z3.sort()} vs {right_z3.sort()}"
            )
        return (left_z3 != right_z3) if is_neq else (left_z3 == right_z3)

    def _safe_bool(self, z3_expr: z3.ExprRef) -> z3.BoolRef:
        if z3.is_bool(z3_expr):
            return z3_expr
        if z3.is_string(z3_expr):
            return z3.Bool(str(z3_expr))
        raise FirestoreUnsupportedSyntaxError(
            f"Expected boolean expression, got sort {z3_expr.sort()}"
        )

    def compile(self, node: ExprNode) -> z3.ExprRef:
        """Recursively compiles a Firestore AST node into a Z3 symbolic expression."""
        if node is None:
            raise ValueError("Cannot compile None expression")

        # Deterministic, injective modeling for hashing.sha256(...) / hashing.*(...) chains
        h_info = _unwrap_hash_expr(node)
        if h_info is not None:
            algo_name, h_args = h_info
            compiled_args = [self.compile(a) for a in h_args] or [z3.StringVal("")]
            arg_sorts = [a.sort() for a in compiled_args]
            sig = (algo_name, tuple(str(s) for s in arg_sorts))
            if sig not in self.hash_functions:
                idx = len(self.hash_functions)
                fwd_fn = z3.Function(f"z3_{algo_name}_{idx}", *arg_sorts, z3.StringSort())
                inv_fns = [
                    z3.Function(f"z3_{algo_name}_{idx}_inv_{i}", z3.StringSort(), s)
                    for i, s in enumerate(arg_sorts)
                ]
                self.hash_functions[sig] = (fwd_fn, inv_fns)
            fwd_fn, inv_fns = self.hash_functions[sig]
            hash_term = fwd_fn(*compiled_args)
            self.background_constraints.append(hash_term != z3.StringVal(""))
            for a_expr, inv_fn in zip(compiled_args, inv_fns):
                self.background_constraints.append(inv_fn(hash_term) == a_expr)
            return hash_term

        # Literals
        if isinstance(node, LiteralNode):
            if node.sort == "Int":
                return z3.IntVal(node.val)
            elif node.sort == "Real":
                return z3.RealVal(str(node.val))
            elif node.sort == "Bool":
                return z3.BoolVal(node.val)
            elif node.sort in ("String", "Path"):
                return z3.StringVal(node.val)
            elif node.sort == "Null":
                return self.get_or_create_null_guard("null_literal")

        if isinstance(node, MapNode):
            if not node.entries:
                return z3.StringVal("{}")
            return z3.StringVal(expr_to_firestore_str(node))

        # Null comparisons: request.auth != null / request.auth == null
        if isinstance(node, BinaryOpNode) and node.op in ("!=", "=="):
            if (
                isinstance(node.left, MemberNode)
                and node.left.full_name() == "request.auth"
                and isinstance(node.right, LiteralNode)
                and node.right.sort == "Null"
            ):
                return self.auth_is_auth if node.op == "!=" else z3.Not(self.auth_is_auth)
            if (
                isinstance(node.right, MemberNode)
                and node.right.full_name() == "request.auth"
                and isinstance(node.left, LiteralNode)
                and node.left.sort == "Null"
            ):
                return self.auth_is_auth if node.op == "!=" else z3.Not(self.auth_is_auth)

            # Ternary null comparisons: (cond ? a : null) == null
            def _compile_is_null(expr_node: ExprNode) -> z3.BoolRef:
                if isinstance(expr_node, LiteralNode) and expr_node.sort == "Null":
                    return z3.BoolVal(True)
                if isinstance(expr_node, TernaryNode):
                    return z3.If(
                        self._safe_bool(self.compile(expr_node.cond)),
                        _compile_is_null(expr_node.true_expr),
                        _compile_is_null(expr_node.false_expr),
                    )
                vn, _ = self.normalize_var_name(expr_node)
                return self.get_or_create_null_guard(vn)

            # Generic variable / ternary null checks: x == null / x != null
            if isinstance(node.right, LiteralNode) and node.right.sort == "Null":
                ng = _compile_is_null(node.left)
                return ng if node.op == "==" else z3.Not(ng)
            if isinstance(node.left, LiteralNode) and node.left.sort == "Null":
                ng = _compile_is_null(node.right)
                return ng if node.op == "==" else z3.Not(ng)

        # Type check operator: expr is list / map / string / int / bool / number / timestamp
        if isinstance(node, TypeCheckNode):
            inner_norm, inner_sort = self.normalize_var_name(node.expr)
            if inner_norm and inner_norm not in self.variables:
                if node.target_type in ("int", "number"):
                    self.get_or_create_var(inner_norm, self.inferred_types.get(inner_norm, "Int"))
                elif node.target_type == "float":
                    self.get_or_create_var(inner_norm, self.inferred_types.get(inner_norm, "Real"))
                elif node.target_type == "bool":
                    self.get_or_create_var(inner_norm, self.inferred_types.get(inner_norm, "Bool"))
                else:
                    self.get_or_create_var(inner_norm, self.inferred_types.get(inner_norm, inner_sort or "String"))
            return self.get_or_create_var(f"is_{node.target_type}_{inner_norm}", "Bool")

        # Ternary expressions (cond ? a : b)
        if isinstance(node, TernaryNode):
            cond_z3 = self._safe_bool(self.compile(node.cond))
            true_is_null = isinstance(node.true_expr, LiteralNode) and node.true_expr.sort == "Null"
            false_is_null = isinstance(node.false_expr, LiteralNode) and node.false_expr.sort == "Null"
            if true_is_null and false_is_null:
                return self.get_or_create_null_guard("null_literal")
            if false_is_null:
                true_z3 = self.compile(node.true_expr)
                return z3.If(cond_z3, true_z3, self._null_sentinel_for_sort(true_z3.sort()))
            if true_is_null:
                false_z3 = self.compile(node.false_expr)
                return z3.If(cond_z3, self._null_sentinel_for_sort(false_z3.sort()), false_z3)
            true_z3 = self.compile(node.true_expr)
            false_z3 = self.compile(node.false_expr)
            true_z3, false_z3 = self._align_numeric_pair(true_z3, false_z3)
            if true_z3.sort() != false_z3.sort():
                raise FirestoreUnsupportedSyntaxError(
                    f"Ternary branches have incompatible sorts: {true_z3.sort()} vs {false_z3.sort()}"
                )
            return z3.If(cond_z3, true_z3, false_z3)

        # Binary operators
        if isinstance(node, BinaryOpNode):
            if node.op == "&&":
                return z3.And(self._safe_bool(self.compile(node.left)), self._safe_bool(self.compile(node.right)))
            if node.op == "||":
                return z3.Or(self._safe_bool(self.compile(node.left)), self._safe_bool(self.compile(node.right)))
            if node.op in ("==", "!="):
                if isinstance(node.right, LiteralNode) and node.right.sort in ("Bool", "Int", "Real"):
                    vname, _ = self.normalize_var_name(node.left)
                    if vname not in self.var_sorts:
                        self.inferred_types[vname] = node.right.sort
                elif isinstance(node.left, LiteralNode) and node.left.sort in ("Bool", "Int", "Real"):
                    vname, _ = self.normalize_var_name(node.right)
                    if vname not in self.var_sorts:
                        self.inferred_types[vname] = node.left.sort

                left_z3 = self.compile(node.left)
                right_z3 = self.compile(node.right)
                return self._safe_eq(left_z3, right_z3, is_neq=(node.op == "!="))
            if node.op in ("<", "<=", ">", ">="):
                left_z3, right_z3 = self._align_numeric_pair(self.compile(node.left), self.compile(node.right))
                if not (z3.is_arith(left_z3) and z3.is_arith(right_z3)):
                    raise FirestoreUnsupportedSyntaxError(
                        f"Relational '{node.op}' requires arithmetic operands, got {left_z3.sort()} and {right_z3.sort()}"
                    )
                if node.op == "<":
                    return left_z3 < right_z3
                if node.op == "<=":
                    return left_z3 <= right_z3
                if node.op == ">":
                    return left_z3 > right_z3
                return left_z3 >= right_z3
            if node.op == "+":
                raw_l = self.compile(node.left)
                raw_r = self.compile(node.right)
                if z3.is_string(raw_l) and z3.is_string(raw_r):
                    return raw_l + raw_r
                left_z3, right_z3 = self._align_numeric_pair(raw_l, raw_r)
                if not (z3.is_arith(left_z3) and z3.is_arith(right_z3)):
                    raise FirestoreUnsupportedSyntaxError(
                        f"Arithmetic '+' requires numeric or string operands, got {left_z3.sort()} and {right_z3.sort()}"
                    )
                return left_z3 + right_z3
            if node.op in ("-", "*", "/"):
                left_z3, right_z3 = self._align_numeric_pair(self.compile(node.left), self.compile(node.right))
                if not (z3.is_arith(left_z3) and z3.is_arith(right_z3)):
                    raise FirestoreUnsupportedSyntaxError(
                        f"Arithmetic '{node.op}' requires numeric operands, got {left_z3.sort()} and {right_z3.sort()}"
                    )
                if node.op == "-":
                    return left_z3 - right_z3
                if node.op == "*":
                    return left_z3 * right_z3
                return left_z3 / right_z3
            if node.op == "in":
                # 1. List literal membership: x in ['a', 'b']
                if isinstance(node.right, ListNode):
                    if not node.right.elements:
                        return z3.BoolVal(False)
                    left_val = self.compile(node.left)
                    clauses = [self._safe_eq(left_val, self.compile(el)) for el in node.right.elements]
                    return z3.Or(*clauses)

                # 2. Map key membership: 'isAdmin' in request.resource.data.keys() or 'isAdmin' in request.resource.data
                m_target, target_name = self._classify_membership_target(node.right)
                pref_kind, _ = self._extract_doc_ref_prefix(node.right)
                if isinstance(node.left, LiteralNode) and isinstance(node.left.val, str):
                    if m_target in ("new_keys", "doc_keys"):
                        return self._get_present_var(target_name, node.left.val)
                    if pref_kind in ("new", "doc"):
                        return self._get_present_var(pref_kind, node.left.val)

                # 3. Relational array membership (e.g. request.auth.uid in resource.data.participants)
                left_norm, _ = self.normalize_var_name(node.left)
                right_norm, _ = self.normalize_var_name(node.right)
                in_list_var = self.get_or_create_var(f"in_{left_norm}_in_{right_norm}", "Bool")
                return in_list_var

        # Unary operators
        if isinstance(node, UnaryOpNode):
            if node.op == "!":
                return z3.Not(self._safe_bool(self.compile(node.expr)))
            if node.op == "-":
                val = self.compile(node.expr)
                if not z3.is_arith(val):
                    raise FirestoreUnsupportedSyntaxError(f"Unary '-' requires numeric sort, got {val.sort()}")
                return -val

        # Method calls: .diff().affectedKeys().hasOnly/hasAny/hasAll, .keys().has..., .get(field, default), .size()
        if isinstance(node, MethodCallNode):
            if node.method_name in ("hasOnly", "hasAny", "hasAll"):
                keys: List[str] = []
                if node.args and isinstance(node.args[0], ListNode):
                    for el in node.args[0].elements:
                        if isinstance(el, LiteralNode) and isinstance(el.val, str):
                            keys.append(el.val)
                        elif isinstance(el, VarNode):
                            keys.append(el.name)
                        else:
                            el_norm, _ = self.normalize_var_name(el)
                            keys.append(el_norm)

                keys_set = set(keys)
                m_target, target_name = self._classify_membership_target(node.obj)
                clean_key_sig = re.sub(r"[^a-zA-Z0-9]+", "_", "_".join(sorted(keys)))[:40]

                if m_target == "diff_affected":
                    if node.method_name == "hasOnly":
                        other_fields = sorted(f for f in self.monitored_fields if f not in keys_set)
                        if not other_fields:
                            return z3.BoolVal(True)
                        return z3.And(*[z3.Not(self._get_changed_var(f)) for f in other_fields])
                    elif node.method_name == "hasAny":
                        if not keys_set:
                            return z3.BoolVal(False)
                        return z3.Or(*[self._get_changed_var(f) for f in sorted(keys_set)])
                    elif node.method_name == "hasAll":
                        if not keys_set:
                            return z3.BoolVal(True)
                        return z3.And(*[self._get_changed_var(f) for f in sorted(keys_set)])

                elif m_target in ("new_keys", "doc_keys"):
                    pk = target_name  # "new" or "doc"
                    if node.method_name == "hasOnly":
                        other_fields = sorted(f for f in self.monitored_fields if f not in keys_set)
                        if not other_fields:
                            return z3.BoolVal(True)
                        return z3.And(*[z3.Not(self._get_present_var(pk, f)) for f in other_fields])
                    elif node.method_name == "hasAny":
                        if not keys_set:
                            return z3.BoolVal(False)
                        return z3.Or(*[self._get_present_var(pk, f) for f in sorted(keys_set)])
                    elif node.method_name == "hasAll":
                        if not keys_set:
                            return z3.BoolVal(True)
                        return z3.And(*[self._get_present_var(pk, f) for f in sorted(keys_set)])

                # Generic list/array field (e.g. resource.data.tags.hasAll([...]) or roles.hasAny([...]))
                var_name = f"list_{target_name}_{node.method_name}_{clean_key_sig}"
                return self.get_or_create_var(var_name, "Bool")

            # Method .get(field_or_path_list, default)
            if node.method_name == "get" and len(node.args) >= 2:
                field_key = self._get_field_arg_key(node.args[0])
                pref_kind, pref = self._extract_doc_ref_prefix(node.obj)
                var_name = f"{pref}{field_key}" if pref else f"{self.normalize_var_name(node.obj)[0]}_{field_key}"

                is_null_default = isinstance(node.args[1], LiteralNode) and node.args[1].sort == "Null"
                default_val: Optional[z3.ExprRef] = None
                field_sort: Optional[str] = None

                if not is_null_default:
                    default_val = self.compile(node.args[1])
                    if z3.is_bool(default_val):
                        field_sort = "Bool"
                    elif z3.is_int(default_val):
                        field_sort = "Int"
                    elif z3.is_real(default_val):
                        field_sort = "Real"
                    else:
                        field_sort = "String"
                else:
                    field_sort = self.inferred_types.get(var_name, self.var_sorts.get(var_name, self.infer_field_sort(field_key)))
                    if field_sort == "Bool":
                        default_val = z3.BoolVal(False)
                    elif field_sort == "Int":
                        default_val = z3.IntVal(0)
                    elif field_sort == "Real":
                        default_val = z3.RealVal(0)
                    else:
                        default_val = z3.StringVal("")

                assert field_sort is not None and default_val is not None
                doc_var = self.get_or_create_var(var_name, field_sort)
                doc_var, default_val = self._align_numeric_pair(doc_var, default_val)
                if doc_var.sort() != default_val.sort():
                    raise FirestoreUnsupportedSyntaxError(
                        f"Sort mismatch on .get('{field_key}', ...): {doc_var.sort()} vs {default_val.sort()}"
                    )
                if pref_kind in ("doc", "new"):
                    field_present = self._get_present_var(pref_kind, field_key)
                else:
                    field_present = self.get_or_create_var(f"has_{var_name}", "Bool")
                return z3.If(field_present, doc_var, default_val)

            if node.method_name == "size":
                norm_name, _ = self.normalize_var_name(node)
                sz_var = self.get_or_create_var(norm_name, "Int")
                self.background_constraints.append(sz_var >= z3.IntVal(0))
                return sz_var

            norm_name, suggested = self.normalize_var_name(node)
            sort_name = self.inferred_types.get(norm_name, suggested or "String")
            return self.get_or_create_var(norm_name, sort_name)

        # Variables, Members, and Indexing
        norm_name, suggested = self.normalize_var_name(node)
        sort_name = self.inferred_types.get(norm_name, suggested or "String")
        return self.get_or_create_var(norm_name, sort_name)


# ---------------------------------------------------------------------------
# Unified Target Builder & Verification Execution
# ---------------------------------------------------------------------------

def _canonical_invariant_key(expr_str: str) -> str:
    return re.sub(r"\s+", "", (expr_str or "").strip().lower())


def _canonical_op_bucket(
    op: str,
    matched_rules: List[AllowRule],
    target_path: Optional[str] = None,
) -> str:
    """Normalizes operation names (read <-> get/list, write <-> create/update/delete) consistently for deduplication."""
    ol = (op or "read").lower().strip()
    bucket_rules = (
        [r for r in matched_rules if r.path == target_path]
        if target_path is not None
        else []
    ) or matched_rules
    if any("read" in (r.raw_operations or []) for r in bucket_rules) and ol in ("read", "get", "list"):
        return "read"
    if any("write" in (r.raw_operations or []) for r in bucket_rules) and ol in ("write", "create", "update", "delete"):
        return "write"
    return ol


def _detect_write_only_intake_paths(
    allow_rules: List[AllowRule],
    trust_graph: TrustGraphInfo,
    allow_zero_multi: bool = True,
) -> Set[str]:
    """Identifies paths with authenticated allow create paired with strictly admin/mod-locked read/update/delete."""
    from .universal_laws import ACCOUNT_ROLE_ENTITIES, WALLET_KEYWORDS
    from .policy_classifier import SENSITIVE_ENTITIES
    from .repo_scanner import normalize_entity_name

    declared_paths = list(dict.fromkeys(r.path for r in allow_rules))

    intake_paths: Set[str] = set()
    for path in declared_paths:
        p_rules = [
            r for r in allow_rules
            if r.path == path or match_rule_path_to_target(r.path, path, allow_zero_multi=allow_zero_multi) is not None
        ]
        ent_norm = normalize_entity_name(path)
        if ent_norm in ACCOUNT_ROLE_ENTITIES or ent_norm in SENSITIVE_ENTITIES:
            continue
        if any(kw in ent_norm for kw in WALLET_KEYWORDS):
            continue

        create_rules = [
            r for r in p_rules
            if "create" in r.operations
            and "update" not in r.operations
            and "delete" not in r.operations
            and "write" not in (r.raw_operations or [])
        ]
        non_create_rules = [
            r for r in p_rules
            if any(op in ("get", "list", "update", "delete") for op in r.operations)
        ]
        if not create_rules or not non_create_rules:
            continue

        # 1. Every create rule must be parseable and Z3-proven to require authentication
        create_auth_ok = True
        for cr in create_rules:
            if cr.parse_error or cr.condition_ast is None:
                create_auth_ok = False
                break
            try:
                comp = FirebaseZ3Compiler(cr.wildcards, operation="create")
                comp.infer_types(cr.condition_ast)
                pol_z3 = comp._safe_bool(comp.compile(cr.condition_ast))
                solver = z3.Solver()
                for bg in comp.background_constraints:
                    solver.add(bg)
                solver.add(pol_z3 == z3.BoolVal(True))
                solver.add(comp.auth_is_auth == z3.BoolVal(False))
                if solver.check() != z3.unsat:
                    create_auth_ok = False
                    break
            except Exception:
                create_auth_ok = False
                break

        if not create_auth_ok:
            continue

        # 2. Every non-create rule (read/get/list/update/delete) must be false or strictly admin/mod-locked
        non_create_locked = True
        for nr in non_create_rules:
            if nr.parse_error or nr.condition_ast is None:
                non_create_locked = False
                break
            if isinstance(nr.condition_ast, LiteralNode) and nr.condition_ast.sort == "Bool" and nr.condition_ast.val is False:
                continue

            # Ensure any external privilege lookups in nr are trusted in Trust Graph
            lookups = _collect_external_lookups(nr.condition_ast)
            untrusted_lookup = False
            for _, raw_p, ref_field, _ in lookups:
                if _is_negative_restriction_field(ref_field):
                    continue
                norm_p = _normalize_ref_path(raw_p)
                key = f"{norm_p}:{ref_field or '*'}"
                if key not in trust_graph.trusted_field_refs and norm_p not in trust_graph.trusted_paths:
                    untrusted_lookup = True
                    break
            if untrusted_lookup:
                non_create_locked = False
                break

            op_mode = "update" if any(op in ("update", "delete") for op in nr.operations) else "read"
            try:
                comp = FirebaseZ3Compiler(nr.wildcards, operation=op_mode)
                comp.infer_types(nr.condition_ast)
                pol_z3 = comp._safe_bool(comp.compile(nr.condition_ast))
                solver = z3.Solver()
                for bg in comp.background_constraints:
                    solver.add(bg)
                solver.add(pol_z3 == z3.BoolVal(True))
                _neutralize_attacker_admin_vars(comp, solver)
                if solver.check() != z3.unsat:
                    non_create_locked = False
                    break
            except Exception:
                non_create_locked = False
                break

        if non_create_locked:
            intake_paths.add(path)

    return intake_paths


def _detect_read_only_paths(
    allow_rules: List[AllowRule],
    allow_zero_multi: bool = True,
) -> Set[str]:
    """Returns paths that have no write/create/update/delete rules or whose covering write rules are all literally false."""
    declared_paths = list(dict.fromkeys(r.path for r in allow_rules))

    ro_paths: Set[str] = set()
    for path in declared_paths:
        p_rules = [
            r for r in allow_rules
            if r.path == path or match_rule_path_to_target(r.path, path, allow_zero_multi=allow_zero_multi) is not None
        ]
        write_rules = [
            r for r in p_rules
            if any(op in ("write", "create", "update", "delete") for op in r.operations)
        ]
        if not write_rules or all(
            wr.parse_error is None
            and isinstance(wr.condition_ast, LiteralNode)
            and wr.condition_ast.sort == "Bool"
            and wr.condition_ast.val is False
            for wr in write_rules
        ):
            ro_paths.add(path)
    return ro_paths


def _detect_append_only_catalog_paths(
    allow_rules: List[AllowRule],
    repo_context: Optional[Dict[str, Any]] = None,
    allow_zero_multi: bool = True,
) -> Set[str]:
    """Identifies shared catalog paths with authenticated create-only writes and no update/delete exposure."""
    from .universal_laws import ACCOUNT_ROLE_ENTITIES, OWNER_WILDCARD_NAMES, PRIVILEGE_FIELD_NAMES, WALLET_KEYWORDS
    from .policy_classifier import SENSITIVE_ENTITIES
    from .repo_scanner import normalize_entity_name

    declared_paths = list(dict.fromkeys(r.path for r in allow_rules))

    sens_map = (repo_context or {}).get("sensitive_fields", {})
    catalog_paths: Set[str] = set()

    for path in declared_paths:
        p_rules = [
            r for r in allow_rules
            if r.path == path or match_rule_path_to_target(r.path, path, allow_zero_multi=allow_zero_multi) is not None
        ]
        path_wildcards = extract_wildcards(path)
        ent_norm = normalize_entity_name(path)
        if ent_norm in ACCOUNT_ROLE_ENTITIES or ent_norm in SENSITIVE_ENTITIES:
            continue
        if any(kw in ent_norm for kw in WALLET_KEYWORDS):
            continue
        if sens_map.get(ent_norm):
            continue
        if any(w.lower() in OWNER_WILDCARD_NAMES for w in path_wildcards):
            continue

        read_rules = [r for r in p_rules if any(op in ("get", "list") for op in r.operations)]
        create_rules = [
            r for r in p_rules
            if "create" in r.operations
            and "update" not in r.operations
            and "delete" not in r.operations
            and "write" not in (r.raw_operations or [])
        ]
        mut_rules = [r for r in p_rules if any(op in ("update", "delete") for op in r.operations)]
        if not read_rules or not create_rules:
            continue

        # Must have NO update/delete exposure (absent or literally false)
        if not all(
            mr.parse_error is None
            and isinstance(mr.condition_ast, LiteralNode)
            and mr.condition_ast.sort == "Bool"
            and mr.condition_ast.val is False
            for mr in mut_rules
        ):
            continue

        # Every create rule must require authentication and not write financial/privilege fields
        create_ok = True
        for cr in create_rules:
            if cr.parse_error or cr.condition_ast is None:
                create_ok = False
                break
            try:
                comp = FirebaseZ3Compiler(cr.wildcards, operation="create")
                comp.infer_types(cr.condition_ast)
                # Ensure create does not mutate wallet/privilege fields
                if any(
                    any(wk in f.lower() for wk in WALLET_KEYWORDS) or f.lower() in PRIVILEGE_FIELD_NAMES
                    for f in comp.monitored_fields
                    if f not in MONITORED_SECURITY_FIELDS
                ):
                    create_ok = False
                    break
                pol_z3 = comp._safe_bool(comp.compile(cr.condition_ast))
                solver = z3.Solver()
                for bg in comp.background_constraints:
                    solver.add(bg)
                solver.add(pol_z3 == z3.BoolVal(True))
                solver.add(comp.auth_is_auth == z3.BoolVal(False))
                if solver.check() != z3.unsat:
                    create_ok = False
                    break
            except Exception:
                create_ok = False
                break

        if create_ok:
            catalog_paths.add(path)

    return catalog_paths


def _classify_firestore_exception_branch(
    branch: ExprNode,
    trust_branches: List[ExprNode],
    wildcards: List[str],
    operation: str,
) -> Optional[str]:
    """Classifies whether a single DNF Firestore rule branch is a safe RBAC or bounded multi-branch path."""
    from .universal_laws import WALLET_KEYWORDS, _inspect_firestore_rule_ast

    trusted_strs = {expr_to_firestore_str(tb) for tb in trust_branches}
    for conj in _split_and_conjuncts(branch):
        if expr_to_firestore_str(conj) in trusted_strs:
            return "rbac_role"
        if _is_trusted_admin_predicate(conj, set(), set(), include_capabilities=True):
            return "rbac_role"

    ast_info = _inspect_firestore_rule_ast(branch, wildcards)
    if ast_info.get("all_branches_counter_only"):
        return "bounded_counter"

    if _extract_bounded_self_join_field(branch) is not None:
        return "bounded_self_join"

    has_caller_scope = bool(
        ast_info.get("auth_bound_wildcards")
        or ast_info.get("auth_bound_doc_fields")
        or ast_info.get("auth_bound_external_exprs")
        or ast_info.get("membership_exprs")
    )
    if operation in ("update", "write") and has_caller_scope:
        for conj in _split_and_conjuncts(branch):
            if (
                isinstance(conj, MethodCallNode)
                and conj.method_name == "hasOnly"
                and conj.args
                and isinstance(conj.args[0], ListNode)
                and isinstance(conj.obj, MethodCallNode)
                and conj.obj.method_name in ("affectedKeys", "changedKeys")
            ):
                k_list = [
                    el.val for el in conj.args[0].elements
                    if isinstance(el, LiteralNode) and isinstance(el.val, str)
                ]
                if len(k_list) == len(conj.args[0].elements) and k_list:
                    all_safe = True
                    for k in k_list:
                        kl = k.lower()
                        if (
                            _is_privilege_field(k)
                            or _is_negative_restriction_field(k)
                            or k in _OWNER_FIELD_CANDIDATES
                            or any(wk in kl for wk in WALLET_KEYWORDS)
                        ):
                            all_safe = False
                            break
                    if all_safe:
                        return "bounded_scoped_has_only"

    return None


def _check_ai_firestore_contradiction(
    rule_ast: Optional[ExprNode],
    inv_ast: Optional[ExprNode],
    wildcards: List[str],
    operation: str,
    trust_branches: List[ExprNode],
) -> Tuple[bool, str]:
    """Tests via Z3 whether a failing Firestore AI invariant solely contradicts trusted RBAC or bounded multi-branches."""
    if rule_ast is None or inv_ast is None:
        return False, ""

    try:
        comp = FirebaseZ3Compiler(wildcards=wildcards, operation=operation)
        comp.infer_types(rule_ast, inv_ast)
        pol_z3 = comp._safe_bool(comp.compile(rule_ast))
        inv_z3 = comp._safe_bool(comp.compile(inv_ast))

        branches = _extract_or_branches_ast(rule_ast, max_branches=96)
        trusted_strs = {expr_to_firestore_str(tb) for tb in trust_branches}

        rbac_nodes: List[ExprNode] = list(trust_branches)
        for br in branches:
            if any(
                expr_to_firestore_str(c) in trusted_strs
                or _is_trusted_admin_predicate(c, set(), set(), include_capabilities=True)
                for c in _split_and_conjuncts(br)
            ):
                rbac_nodes.append(br)

        # Check 1: RBAC exclusion proof in Z3 (excluding trusted RBAC predicates makes rule => AI hold)
        if rbac_nodes:
            rbac_z3s = []
            for rb in rbac_nodes:
                try:
                    rbac_z3s.append(comp._safe_bool(comp.compile(rb)))
                except Exception:
                    continue
            if rbac_z3s:
                s = z3.Solver()
                for bg in comp.background_constraints:
                    s.add(bg)
                s.add(pol_z3 == z3.BoolVal(True))
                s.add(z3.Not(inv_z3))
                for rz in rbac_z3s:
                    s.add(z3.Not(rz))
                if s.check() == z3.unsat:
                    return True, "counterexample relies exclusively on explicit trusted RBAC/role branch(es)"

        # Check 2: Multi-branch partial paraphrase (>= 1 branch satisfies AI, every violating branch is safe RBAC/bounded)
        if len(branches) >= 2:
            satisfied = 0
            violating: List[ExprNode] = []
            for br in branches:
                br_z3 = comp._safe_bool(comp.compile(br))
                bs = z3.Solver()
                for bg in comp.background_constraints:
                    bs.add(bg)
                bs.add(br_z3 == z3.BoolVal(True))
                bs.add(z3.Not(inv_z3))
                if bs.check() == z3.unsat:
                    satisfied += 1
                else:
                    violating.append(br)

            if satisfied >= 1 and violating:
                reasons: List[str] = []
                for vbr in violating:
                    cls_tag = _classify_firestore_exception_branch(vbr, trust_branches, wildcards, operation)
                    if not cls_tag:
                        return False, ""
                    reasons.append(cls_tag)
                unique_reasons = sorted(set(reasons))
                return (
                    True,
                    f"AI invariant omitted {len(violating)} legitimate policy branch(es) ({', '.join(unique_reasons)}) while Universal Laws passed",
                )
    except Exception as exc:
        _fb_logger.debug("AI contradiction check skipped due to Z3 error: %s", exc)
        return False, ""

    return False, ""


def build_firebase_targets(
    file_path: str,
    content: Optional[str] = None,
    auto_laws: bool = True,
    use_ai: bool = False,
    lockfile_path: Optional[str] = None,
    extra_specs: Optional[List[Any]] = None,
    prefer_ai_on_dedup: bool = False,
    repo_context: Optional[Dict[str, Any]] = None,
    custom_llm_fn: Optional[Any] = None,
    allow_live_ai_repair: bool = False,
) -> Tuple[List[FirebaseTarget], List[Tuple[str, List[str]]]]:
    """Single unified target builder shared by verify, review, init, and discover."""
    if content is None:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()

    explicit_targets, discovered, allow_rules, functions, trust_graph = parse_firestore_rules_with_context(
        content, file_path=file_path
    )

    # Preserve strict 1-to-1 explicit mode when explicit // INVARIANT comments exist and no extra_specs injected
    if explicit_targets and not extra_specs:
        return explicit_targets, discovered

    allow_zero_multi = _parse_rules_version(content) != "1"
    rule_index_map: Dict[int, AllowRule] = {idx: r for idx, r in enumerate(allow_rules)}
    rule_id_to_idx: Dict[int, int] = {id(r): idx for idx, r in enumerate(allow_rules)}

    def _match_rules_with_mappings(inv_spec: Any) -> Tuple[str, List[Tuple[AllowRule, Dict[str, ExprNode]]]]:
        target_op = (inv_spec.operation or "read").lower().strip()
        matched_pairs = _match_overlapping_rules(
            inv_spec.target,
            target_op,
            allow_rules,
            allow_zero_multi=allow_zero_multi,
            allow_single_same_path_fallback=True,
        )
        return target_op, matched_pairs

    def match_rules_for_spec(inv_spec: Any) -> Tuple[str, List[AllowRule]]:
        target_op, matched_pairs = _match_rules_with_mappings(inv_spec)
        return target_op, [r for r, _ in matched_pairs]

    def build_target_from_spec(inv_spec: Any) -> Optional[FirebaseTarget]:
        target_op, matched_pairs = _match_rules_with_mappings(inv_spec)
        matching_rules = [r for r, _ in matched_pairs]
        if not matching_rules:
            return None

        target_raw_op: Optional[str] = None
        for r in matching_rules:
            for rop in (r.raw_operations or []):
                if target_op in OPERATION_EXPANSIONS.get(rop, [rop]) or target_op == rop:
                    target_raw_op = rop
                    break
            if target_raw_op:
                break

        # If matching rule itself failed parsing, do NOT build a fake LiteralNode(True) verification!
        parse_errs = [r.parse_error for r in matching_rules if r.parse_error]
        if parse_errs or any(r.condition_ast is None for r in matching_rules):
            err_msg = "; ".join(parse_errs) or "Unparseable Firestore rule expression"
            _, combined_raw_sql, all_wildcards = _combine_matched_rule_asts(inv_spec.target, matched_pairs)
            return FirebaseTarget(
                file_path=file_path,
                path=inv_spec.target,
                operation=target_op,
                raw_operation=target_raw_op or target_op,
                rule_sql=combined_raw_sql,
                rule_ast=None,
                invariant_sql=inv_spec.expression_str,
                invariant_ast=None,
                wildcards=all_wildcards,
                source=inv_spec.source,
                description=inv_spec.description,
                service_type=matching_rules[0].service_type,
                status_override="UNVERIFIED",
                override_reason=err_msg,
                parse_error=err_msg,
            )

        # Inline helper functions on invariant AST (especially for .mathguard.yml & AI invariants)
        inv_ast = inv_spec.expression_ast
        if inv_ast is not None:
            helper_err = check_inlined_helper_errors(inv_ast, functions)
            if helper_err:
                _, combined_raw_sql, all_wildcards = _combine_matched_rule_asts(inv_spec.target, matched_pairs)
                return FirebaseTarget(
                    file_path=file_path,
                    path=inv_spec.target,
                    operation=target_op,
                    raw_operation=target_raw_op or target_op,
                    rule_sql=combined_raw_sql,
                    rule_ast=None,
                    invariant_sql=inv_spec.expression_str,
                    invariant_ast=None,
                    wildcards=all_wildcards,
                    source=inv_spec.source,
                    description=inv_spec.description,
                    service_type=matching_rules[0].service_type,
                    status_override="UNVERIFIED",
                    override_reason=helper_err,
                    parse_error=helper_err,
                )
            inv_ast = inline_functions(inv_ast, functions)

        combined_ast, combined_raw_sql, all_wildcards = _combine_matched_rule_asts(inv_spec.target, matched_pairs)

        return FirebaseTarget(
            file_path=file_path,
            path=inv_spec.target,
            operation=target_op,
            raw_operation=target_raw_op or target_op,
            rule_sql=combined_raw_sql,
            rule_ast=combined_ast,
            invariant_sql=inv_spec.expression_str,
            invariant_ast=inv_ast,
            wildcards=all_wildcards,
            source=inv_spec.source,
            description=inv_spec.description,
            plain_english=getattr(inv_spec, "plain_english", None),
            evidence=getattr(inv_spec, "evidence", None),
            service_type=matching_rules[0].service_type,
        )

    # 1. Explicit targets (if combined with extra_specs in discover)
    explicit_list: List[FirebaseTarget] = list(explicit_targets)

    # 2. Unparseable AllowRules -> explicit UNVERIFIED targets (never fake literal true!)
    unverified_targets: List[FirebaseTarget] = []
    valid_rules_with_idx: List[Tuple[int, AllowRule]] = []
    for idx, r in enumerate(allow_rules):
        if r.parse_error or r.condition_ast is None:
            ops = r.raw_operations or r.operations
            for op in ops:
                unverified_targets.append(
                    FirebaseTarget(
                        file_path=file_path,
                        path=r.path,
                        operation=op,
                        raw_operation=op,
                        rule_sql=r.condition_raw,
                        rule_ast=None,
                        invariant_sql="valid_security_rule",
                        invariant_ast=None,
                        wildcards=list(r.wildcards),
                        source="PARSER",
                        description=f"Unsupported Firestore syntax in rule condition on '{r.path}'",
                        service_type=r.service_type,
                        status_override="UNVERIFIED",
                        override_reason=r.parse_error or "Unsupported Firestore rule syntax",
                        parse_error=r.parse_error,
                    )
                )
        else:
            valid_rules_with_idx.append((idx, r))

    # 3. Lockfile specs (skip stale AUTO-LAW:* entries when auto_laws=True synthesizes them live)
    locked_targets: List[FirebaseTarget] = []
    if lockfile_path and os.path.exists(lockfile_path):
        from .config_loader import get_locked_invariants_for_file
        locked_specs = get_locked_invariants_for_file(
            file_path,
            lockfile_path,
            skip_auto_laws=bool(auto_laws),
        )
        for ls in locked_specs:
            t = build_target_from_spec(ls)
            if t:
                locked_targets.append(t)

    # 4. Universal Laws across valid rules (passing Trust Graph context + overlapping rules!)
    auto_law_targets: List[FirebaseTarget] = []
    if auto_laws:
        from .universal_laws import generate_firestore_universal_laws
        write_only_intake_paths = _detect_write_only_intake_paths(
            allow_rules, trust_graph, allow_zero_multi=allow_zero_multi
        )
        read_only_paths = _detect_read_only_paths(allow_rules, allow_zero_multi=allow_zero_multi)
        append_only_catalog_paths = _detect_append_only_catalog_paths(
            allow_rules, repo_context=repo_context, allow_zero_multi=allow_zero_multi
        )
        for idx, r in valid_rules_with_idx:
            ops_to_evaluate = r.raw_operations or r.operations
            is_intake = r.path in write_only_intake_paths
            is_ro = r.path in read_only_paths
            is_cat = r.path in append_only_catalog_paths
            for op in ops_to_evaluate:
                op_pairs = _match_overlapping_rules(
                    r.path,
                    op,
                    allow_rules,
                    allow_zero_multi=allow_zero_multi,
                    allow_single_same_path_fallback=False,
                )
                valid_pairs = [(mr, m) for mr, m in op_pairs if not mr.parse_error and mr.condition_ast is not None]
                if not valid_pairs:
                    valid_pairs = [(r, {})]
                eff_ast, eff_raw, eff_wildcards = _combine_matched_rule_asts(
                    r.path, valid_pairs, omit_false_when_nonempty=True
                )
                eff_admin_branches: List[ExprNode] = []
                eff_mod_branches: List[ExprNode] = []
                for mr, mapping in valid_pairs:
                    mr_idx = rule_id_to_idx.get(id(mr))
                    if mr_idx is None:
                        continue
                    for tb in trust_graph.trusted_branches_by_rule.get(mr_idx, []):
                        eff_admin_branches.append(_substitute_path_wildcards(tb, mapping))
                    for mb in trust_graph.trusted_mod_branches_by_rule.get(mr_idx, []):
                        eff_mod_branches.append(_substitute_path_wildcards(mb, mapping))
                laws = generate_firestore_universal_laws(
                    path=r.path,
                    wildcards=eff_wildcards,
                    operations=[op],
                    condition_raw=eff_raw,
                    condition_ast=eff_ast,
                    trusted_admin_paths=trust_graph.trusted_paths,
                    trusted_admin_branches=eff_admin_branches,
                    trusted_mod_branches=eff_mod_branches,
                    repo_context=repo_context,
                    is_write_only_intake=is_intake,
                    is_read_only_path=is_ro,
                    is_append_only_catalog=is_cat,
                )
                for law in laws:
                    t = build_target_from_spec(law)
                    if t:
                        auto_law_targets.append(t)

    # 5. AI Inferred specs (either pre-supplied via discover or generated via use_ai)
    specs_to_use = list(extra_specs or [])
    if use_ai and not extra_specs:
        from .ai_invariants import generate_ai_invariants
        specs_to_use.extend(generate_ai_invariants(content, file_type="rules", custom_llm_fn=custom_llm_fn))

    raw_ai_pairs: List[Tuple[Any, FirebaseTarget]] = []
    for ai_s in specs_to_use:
        t = build_target_from_spec(ai_s)
        if t:
            raw_ai_pairs.append((ai_s, t))

    ai_targets: List[FirebaseTarget] = []
    if raw_ai_pairs and auto_law_targets:
        from .ai_invariants import attempt_semantic_invariant_repair, query_llm

        repair_llm = custom_llm_fn
        if repair_llm is None and (use_ai or allow_live_ai_repair):
            if os.environ.get("GEMINI_API_KEY") or os.environ.get("OPENROUTER_API_KEY"):
                repair_llm = query_llm

        law_safety_cache: Dict[int, bool] = {}

        def _laws_all_safe_for(ai_t: FirebaseTarget) -> Tuple[bool, bool]:
            ai_ops = set(OPERATION_EXPANSIONS.get(ai_t.operation, [ai_t.operation]))
            matched_laws = [
                lt for lt in auto_law_targets
                if lt.path == ai_t.path
                and bool(ai_ops & set(OPERATION_EXPANSIONS.get(lt.operation, [lt.operation])))
            ]
            if not matched_laws:
                return False, False
            for lt in matched_laws:
                lid = id(lt)
                if lid not in law_safety_cache:
                    law_safety_cache[lid] = verify_firebase_target(lt).is_safe
                if not law_safety_cache[lid]:
                    return True, False
            return True, True

        for ai_spec, ai_t in raw_ai_pairs:
            ai_res = verify_firebase_target(ai_t)
            if ai_res.is_safe:
                ai_targets.append(ai_t)
                continue

            has_laws, laws_safe = _laws_all_safe_for(ai_t)
            if not (has_laws and laws_safe and ai_res.status == "BUG FOUND (SAT)"):
                ai_targets.append(ai_t)
                continue

            _, matched_pairs = _match_rules_with_mappings(ai_spec)
            t_branches: List[ExprNode] = []
            for mr, mapping in matched_pairs:
                ridx = rule_id_to_idx.get(id(mr))
                if ridx is not None:
                    for tb in trust_graph.trusted_branches_by_rule.get(ridx, []):
                        t_branches.append(_substitute_path_wildcards(tb, mapping))
                    for mb in trust_graph.trusted_mod_branches_by_rule.get(ridx, []):
                        t_branches.append(_substitute_path_wildcards(mb, mapping))

            is_contradiction, reason = _check_ai_firestore_contradiction(
                ai_t.rule_ast,
                ai_t.invariant_ast,
                ai_t.wildcards,
                ai_t.operation,
                t_branches,
            )
            if not is_contradiction:
                ai_targets.append(ai_t)
                continue

            # Attempt 1 semantic repair if LLM available
            accepted_repaired: Optional[FirebaseTarget] = None
            if repair_llm is not None:
                rep_spec = attempt_semantic_invariant_repair(
                    broken_spec=ai_spec,
                    policy_sql=ai_t.rule_sql,
                    counterexample=ai_res.counterexample,
                    file_type="rules",
                    llm_fn=repair_llm,
                    rules_functions=functions,
                    wildcards=ai_t.wildcards,
                    contradiction_reason=reason,
                )
                if rep_spec is not None:
                    rep_t = build_target_from_spec(rep_spec)
                    if rep_t is not None:
                        rep_res = verify_firebase_target(rep_t)
                        if rep_res.is_safe:
                            accepted_repaired = rep_t
                        else:
                            still_contra, _ = _check_ai_firestore_contradiction(
                                rep_t.rule_ast,
                                rep_t.invariant_ast,
                                rep_t.wildcards,
                                rep_t.operation,
                                t_branches,
                            )
                            if not still_contra:
                                accepted_repaired = rep_t

            if accepted_repaired is not None:
                ai_targets.append(accepted_repaired)
            else:
                _fb_logger.info(
                    "Dropping partial AI-INFERRED invariant on %s (%s) — %s",
                    ai_t.path,
                    ai_t.operation,
                    reason,
                )
    else:
        ai_targets = [t for _, t in raw_ai_pairs]

    # Combine with explicit priority order:
    ordered_candidates: List[FirebaseTarget] = []
    ordered_candidates.extend(explicit_list)
    ordered_candidates.extend(trust_graph.trust_escalation_targets)
    ordered_candidates.extend(unverified_targets)
    if prefer_ai_on_dedup:
        ordered_candidates.extend(ai_targets)
        ordered_candidates.extend(locked_targets)
    else:
        ordered_candidates.extend(locked_targets)
        ordered_candidates.extend(ai_targets)
    ordered_candidates.extend(auto_law_targets)

    # Unified Deduplication normalizing read<->get/list and write<->create/update/delete cleanly
    seen_keys: Set[Tuple[str, str, str]] = set()
    deduped_targets: List[FirebaseTarget] = []
    for t in ordered_candidates:
        if t.status_override == "UNVERIFIED":
            key = (t.path, t.operation, f"UNVERIFIED:{t.override_reason or ''}")
        elif t.status_override == "CRITICAL_INDIRECT_PRIVILEGE_ESCALATION":
            key = (t.path, "escalation", t.override_reason or t.invariant_sql)
        else:
            _, matched = match_rules_for_spec(
                type("_Spec", (), {"target": t.path, "operation": t.operation})()
            )
            canon_op = _canonical_op_bucket(t.operation, matched, target_path=t.path)
            key = (t.path, canon_op, _canonical_invariant_key(t.invariant_sql))

        if key not in seen_keys:
            seen_keys.add(key)
            deduped_targets.append(t)

    return deduped_targets, discovered


def verify_firebase_target(target: FirebaseTarget) -> VerificationResult:
    """Formally verifies a FirebaseTarget against its safety invariant using Z3."""
    start_time = time.perf_counter()

    # Immediate status overrides (Unverified parse failures, Indirect Privilege Escalation, etc.)
    if target.status_override:
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        if target.status_override == "UNVERIFIED":
            return VerificationResult(
                file_path=target.file_path,
                table_name=target.path,
                target_type=f"Firestore Rule ({target.raw_operation or target.operation})",
                policy_name=f"allow {target.raw_operation or target.operation}",
                policy_sql=target.rule_sql,
                invariant_sql=target.invariant_sql,
                is_safe=False,
                status="UNVERIFIED (UNSUPPORTED_SYNTAX)",
                solve_time_ms=elapsed_ms,
                error=target.override_reason or target.parse_error or "Unsupported Firestore syntax",
                source=target.source,
                description=target.description,
                severity="UNVERIFIED",
                classification_reason=f"Unsupported syntax: {target.override_reason or target.parse_error}",
                operation=target.raw_operation or target.operation,
                unsupported_clause=target.override_reason or target.parse_error,
            )

        return VerificationResult(
            file_path=target.file_path,
            table_name=target.path,
            target_type=f"Firestore Rule ({target.operation})",
            policy_name=f"allow {target.operation}",
            policy_sql=target.rule_sql,
            invariant_sql=target.invariant_sql,
            is_safe=False,
            status="BUG FOUND (SAT)",
            solve_time_ms=elapsed_ms,
            source=target.source,
            description=target.description,
            severity="CRITICAL",
            classification_reason=target.override_reason,
            operation=target.operation,
        )

    if target.rule_ast is None or target.invariant_ast is None:
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        msg = target.parse_error or "Missing parsed AST"
        return VerificationResult(
            file_path=target.file_path,
            table_name=target.path,
            target_type=f"Firestore Rule ({target.raw_operation or target.operation})",
            policy_name=f"allow {target.raw_operation or target.operation}",
            policy_sql=target.rule_sql,
            invariant_sql=target.invariant_sql,
            is_safe=False,
            status="UNVERIFIED (UNSUPPORTED_SYNTAX)",
            solve_time_ms=elapsed_ms,
            error=msg,
            source=target.source,
            description=target.description,
            severity="UNVERIFIED",
            classification_reason=f"Unsupported syntax: {msg}",
            operation=target.raw_operation or target.operation,
            unsupported_clause=msg,
        )

    compiler = FirebaseZ3Compiler(target.wildcards, operation=target.operation)

    try:
        compiler.infer_types(target.rule_ast, target.invariant_ast)
        z3_policy = compiler._safe_bool(compiler.compile(target.rule_ast))
        z3_invariant = compiler._safe_bool(compiler.compile(target.invariant_ast))

        solver = z3.Solver()
        for bg in compiler.background_constraints:
            solver.add(bg)

        # Safety Check: Policy grants access AND safety invariant is violated
        solver.add(z3_policy == z3.BoolVal(True))
        solver.add(z3.Not(z3_invariant))

        check_res = solver.check()
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0

        target_type_name = (
            f"Firestore Rule ({target.raw_operation} - {target.operation})"
            if target.raw_operation and target.raw_operation != target.operation
            else f"Firestore Rule ({target.raw_operation or target.operation})"
        )
        policy_display_name = f"allow {target.raw_operation or target.operation}"
        resolved_op = target.raw_operation or target.operation

        if check_res == z3.unsat:
            return VerificationResult(
                file_path=target.file_path,
                table_name=target.path,
                target_type=target_type_name,
                policy_name=policy_display_name,
                policy_sql=target.rule_sql,
                invariant_sql=target.invariant_sql,
                is_safe=True,
                status="PROVEN SAFE (UNSAT)",
                solve_time_ms=elapsed_ms,
                counterexample=None,
                counterexample_details=None,
                source=target.source,
                description=target.description,
                plain_english=target.plain_english,
                evidence=target.evidence,
                operation=resolved_op,
            )
        elif check_res == z3.sat:
            model = solver.model()
            counterexample: Dict[str, Any] = {}
            details: List[VariableAssignment] = []

            for var_name, var_expr in sorted(compiler.variables.items()):
                sort_name = compiler.var_sorts.get(var_name, "Unknown")
                eval_val = model.eval(var_expr, model_completion=True)

                if z3.is_int_value(eval_val):
                    py_val: Any = eval_val.as_long()
                    display_str = str(py_val)
                elif z3.is_bool(eval_val):
                    py_val = z3.is_true(eval_val)
                    display_str = "true" if py_val else "false"
                elif z3.is_string_value(eval_val):
                    py_val = eval_val.as_string()
                    display_str = f"'{py_val}'"
                else:
                    py_val = str(eval_val)
                    display_str = py_val

                counterexample[var_name] = py_val
                details.append(
                    VariableAssignment(
                        name=var_name,
                        sort=sort_name,
                        value=py_val,
                        display=display_str,
                    )
                )

            return VerificationResult(
                file_path=target.file_path,
                table_name=target.path,
                target_type=target_type_name,
                policy_name=policy_display_name,
                policy_sql=target.rule_sql,
                invariant_sql=target.invariant_sql,
                is_safe=False,
                status="BUG FOUND (SAT)",
                solve_time_ms=elapsed_ms,
                counterexample=counterexample,
                counterexample_details=details,
                source=target.source,
                description=target.description,
                plain_english=target.plain_english,
                evidence=target.evidence,
                operation=resolved_op,
            )
        else:
            return VerificationResult(
                file_path=target.file_path,
                table_name=target.path,
                target_type=target_type_name,
                policy_name=policy_display_name,
                policy_sql=target.rule_sql,
                invariant_sql=target.invariant_sql,
                is_safe=False,
                status="UNKNOWN (UNDECIDABLE)",
                solve_time_ms=elapsed_ms,
                error="Z3 solver returned unknown",
                source=target.source,
                description=target.description,
                plain_english=target.plain_english,
                evidence=target.evidence,
                operation=resolved_op,
            )

    except FirestoreUnsupportedSyntaxError as e:
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        return VerificationResult(
            file_path=target.file_path,
            table_name=target.path,
            target_type=f"Firestore Rule ({target.raw_operation or target.operation})",
            policy_name=f"allow {target.raw_operation or target.operation}",
            policy_sql=target.rule_sql,
            invariant_sql=target.invariant_sql,
            is_safe=False,
            status="UNVERIFIED (UNSUPPORTED_SYNTAX)",
            solve_time_ms=elapsed_ms,
            error=str(e),
            source=target.source,
            description=target.description,
            plain_english=target.plain_english,
            evidence=target.evidence,
            severity="UNVERIFIED",
            classification_reason=f"Unsupported syntax: {e}",
            operation=target.raw_operation or target.operation,
            unsupported_clause=str(e),
        )
    except Exception as e:
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        return VerificationResult(
            file_path=target.file_path,
            table_name=target.path,
            target_type=f"Firestore Rule ({target.raw_operation or target.operation})",
            policy_name=f"allow {target.raw_operation or target.operation}",
            policy_sql=target.rule_sql,
            invariant_sql=target.invariant_sql,
            is_safe=False,
            status="ERROR",
            solve_time_ms=elapsed_ms,
            error=str(e),
            source=target.source,
            description=target.description,
            plain_english=target.plain_english,
            evidence=target.evidence,
            severity="ERROR",
            operation=target.raw_operation or target.operation,
        )


def verify_firebase_file(
    file_path: str,
    auto_laws: bool = True,
    use_ai: bool = False,
    lockfile_path: Optional[str] = None,
    repo_context: Optional[Dict[str, Any]] = None,
) -> List[VerificationResult]:
    """Parses and verifies all targets in a Firebase .rules file via the unified target builder."""
    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read()

    deduped_targets, discovered = build_firebase_targets(
        file_path=file_path,
        content=content,
        auto_laws=auto_laws,
        use_ai=use_ai,
        lockfile_path=lockfile_path,
        repo_context=repo_context,
    )

    if not deduped_targets:
        file_name = os.path.basename(file_path)
        console.print(
            Panel(
                f"[bold yellow]Notice:[/bold yellow] No [cyan]// INVARIANT[/cyan] annotations were detected in [bold]{file_name}[/bold].\n"
                f"[dim]MathGuard successfully parsed [bold white]{len(discovered)}[/bold white] allow rule definition(s) across document paths.[/dim]",
                title=f"[bold yellow]MathGuard Surface Discovery: {file_name}[/bold yellow]",
                border_style="yellow",
                box=box.ROUNDED,
            )
        )
        return []

    return [verify_firebase_target(t) for t in deduped_targets]
