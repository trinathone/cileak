#!/usr/bin/env python3
"""cileak: static audit of secret flows in GitHub Actions workflows.

Part 1: scoped YAML subset parser, secret/env collection, CLI skeleton.
Standard library only, no network access. Only secret NAMES are ever printed,
never values.

Supported YAML subset (anything else raises ValueError with a line number):
  key: value pairs, nested mappings by indentation, "- item" lists,
  block scalars (| |- |+ > >- >+) kept verbatim, single and double quoted
  scalars, inline comments, simple one-level flow mappings and sequences.
Unsupported: anchors, aliases, merge keys, tags, nested flow collections,
multi-document files, complex keys, multi-line quoted or plain scalars.
"""

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

__version__ = "0.1.0"

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}
ALL_SECRETS = "*ALL*"


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class Step:
    name: str
    uses: str | None
    with_args: dict
    env: dict            # var name -> raw string value (workflow/job env merged in)
    run: str | None
    run_start_line: int  # 1-based line of the first line of the run block
    line: int            # 1-based line where the step starts
    env_lines: dict = field(default_factory=dict)    # var name -> 1-based line
    with_lines: dict = field(default_factory=dict)   # arg name -> 1-based line
    env_binding: dict = field(default_factory=dict)  # var name -> secret name


@dataclass
class Job:
    name: str
    steps: list


@dataclass
class Workflow:
    path: str
    name: str
    jobs: list
    triggers: list = field(default_factory=list)


@dataclass
class SecretRef:
    secret_name: str
    workflow_path: str
    file_line: int
    where: str  # 'env', 'run' or 'with'


@dataclass
class Finding:
    workflow_path: str
    file: str
    line: int
    secret: str
    sink: str
    severity: str
    message: str


# ---------------------------------------------------------------------------
# Scoped YAML subset parser
# ---------------------------------------------------------------------------

@dataclass
class Node:
    """A parsed value plus the 1-based line it came from."""
    value: object          # str, dict[str, Node] or list[Node]
    line: int
    start: int = 0         # first content line of a block scalar


_ALIAS_RE = re.compile(r"^[&*][A-Za-z0-9_-]+")
_BLOCK_HEADER_RE = re.compile(r"^[|>][0-9+-]*$")


def _strip_comment(s):
    """Drop a trailing '# comment' that sits outside quotes."""
    quote = None
    prev = None  # last non-space character seen
    i = 0
    while i < len(s):
        ch = s[i]
        if quote:
            if quote == '"' and ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "'\"" and (prev is None or prev in ":,[{-"):
            quote = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            return s[:i].rstrip()
        if ch not in " \t":
            prev = ch
        i += 1
    return s.rstrip()


def _find_colon(s):
    """Index of the first ':' outside quotes that ends a key, or -1."""
    quote = None
    i = 0
    while i < len(s):
        ch = s[i]
        if quote:
            if quote == '"' and ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "'\"" and i == 0:
            quote = ch
        elif ch == ":" and (i + 1 == len(s) or s[i + 1] in " \t"):
            return i
        i += 1
    return -1


def _split_flow(inner):
    """Split a flow collection body on commas outside quotes."""
    parts, cur, quote = [], [], None
    for ch in inner:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
            cur.append(ch)
        elif ch == ",":
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


class _Parser:
    def __init__(self, text):
        # Mutable (line number, text) pairs; list items are rewritten in place.
        self.lines = [(i + 1, raw.rstrip("\r\n")) for i, raw in enumerate(text.split("\n"))]

    # -- line helpers --------------------------------------------------------

    def _ind(self, idx):
        ln, text = self.lines[idx]
        stripped = text.lstrip(" ")
        if stripped.startswith("\t"):
            raise ValueError(f"line {ln}: tab character in indentation is not supported")
        return len(text) - len(stripped)

    def _sig(self, idx):
        """Index of the next significant (non-blank, non-comment) line."""
        while idx < len(self.lines):
            ln, text = self.lines[idx]
            s = text.strip()
            if s and not s.startswith("#"):
                if text.startswith("---") and s == "---" or s == "...":
                    raise ValueError(f"line {ln}: multi-document files are not supported")
                return idx
            idx += 1
        return idx

    # -- entry point ---------------------------------------------------------

    def parse(self):
        idx = 0
        # A single leading document marker is harmless.
        while idx < len(self.lines):
            s = self.lines[idx][1].strip()
            if s and not s.startswith("#"):
                break
            idx += 1
        if idx < len(self.lines) and self.lines[idx][1].strip() == "---":
            idx += 1
        idx = self._sig(idx)
        if idx >= len(self.lines):
            raise ValueError("file is empty")
        node, idx = self._block(idx, self._ind(idx))
        idx = self._sig(idx)
        if idx < len(self.lines):
            raise ValueError(f"line {self.lines[idx][0]}: unexpected content or indentation")
        return node

    def _block(self, idx, indent):
        text = self.lines[idx][1].lstrip(" ")
        if text == "-" or text.startswith("- "):
            return self._list(idx, indent)
        return self._map(idx, indent)

    # -- mappings and lists --------------------------------------------------

    def _map(self, idx, indent):
        result = {}
        first_line = self.lines[idx][0]
        while True:
            idx = self._sig(idx)
            if idx >= len(self.lines):
                break
            ln, text = self.lines[idx]
            ind = self._ind(idx)
            if ind < indent:
                break
            if ind > indent:
                raise ValueError(f"line {ln}: unexpected indentation")
            body = text[ind:]
            if body == "-" or body.startswith("- "):
                break
            if body.startswith("? "):
                raise ValueError(f"line {ln}: complex keys ('? ') are not supported")
            clean = _strip_comment(body)
            colon = _find_colon(clean)
            if colon < 0:
                raise ValueError(f"line {ln}: expected 'key: value', got {clean[:40]!r}")
            key = self._unquote(clean[:colon].strip(), ln)
            if key == "<<":
                raise ValueError(f"line {ln}: merge keys ('<<') are not supported")
            if _ALIAS_RE.match(clean[:colon].strip()):
                raise ValueError(f"line {ln}: anchors and aliases are not supported")
            node, idx = self._value(clean[colon + 1:].strip(), idx, indent, ln, True)
            result[key] = node
        return Node(result, first_line), idx

    def _list(self, idx, indent):
        items = []
        first_line = self.lines[idx][0]
        while True:
            idx = self._sig(idx)
            if idx >= len(self.lines):
                break
            ln, text = self.lines[idx]
            ind = self._ind(idx)
            if ind < indent:
                break
            if ind > indent:
                raise ValueError(f"line {ln}: unexpected indentation")
            body = text[ind:]
            if not (body == "-" or body.startswith("- ")):
                break
            raw_rest = body[1:].lstrip(" ")
            clean = _strip_comment(raw_rest)
            if clean and clean[0] not in "{[|>'\"" and _find_colon(clean) >= 0:
                # "- key: value": rewrite the line as a mapping entry at the
                # column where the key starts, then parse that mapping.
                col = len(text) - len(raw_rest)
                self.lines[idx] = (ln, " " * col + raw_rest)
                mapping, idx = self._map(idx, col)
                items.append(Node(mapping.value, ln))
            else:
                node, idx = self._value(clean, idx, indent, ln, False)
                items.append(Node(node.value, ln, node.start))
        return Node(items, first_line), idx

    # -- values --------------------------------------------------------------

    def _value(self, rest, idx, indent, ln, allow_same_indent):
        if rest == "":
            j = self._sig(idx + 1)
            if j < len(self.lines):
                nind = self._ind(j)
                nbody = self.lines[j][1][nind:]
                is_item = nbody == "-" or nbody.startswith("- ")
                if nind > indent or (allow_same_indent and nind == indent and is_item):
                    child, nxt = self._block(j, nind)
                    return Node(child.value, ln), nxt
            return Node("", ln), idx + 1
        if rest[0] in "|>":
            return self._block_scalar(rest, idx, indent, ln)
        return Node(self._inline(rest, ln), ln), idx + 1

    def _block_scalar(self, header, idx, indent, ln):
        if not _BLOCK_HEADER_RE.match(header):
            raise ValueError(f"line {ln}: unsupported block scalar header {header!r}")
        collected = []  # (line number, text) pairs, verbatim minus indentation
        block_indent = None
        j = idx + 1
        while j < len(self.lines):
            lj, t = self.lines[j]
            if t.strip() == "":
                collected.append((lj, ""))
                j += 1
                continue
            ind = len(t) - len(t.lstrip(" "))
            if block_indent is None:
                if ind <= indent:
                    break
                block_indent = ind
            elif ind < block_indent:
                break
            collected.append((lj, t[block_indent:]))
            j += 1
        while collected and collected[-1][1] == "":
            collected.pop()
        while collected and collected[0][1] == "":
            collected.pop(0)
        if not collected:
            return Node("", ln, ln + 1), j
        text = "\n".join(t for _, t in collected)
        if "-" not in header:
            text += "\n"
        return Node(text, ln, collected[0][0]), j

    def _inline(self, s, ln):
        if _ALIAS_RE.match(s):
            raise ValueError(f"line {ln}: anchors and aliases are not supported")
        if s.startswith("!"):
            raise ValueError(f"line {ln}: YAML tags are not supported")
        if s[0] in "{[":
            closer = "}" if s[0] == "{" else "]"
            if not s.endswith(closer):
                raise ValueError(f"line {ln}: multi-line flow collections are not supported")
            inner = s[1:-1]
            if "{" in inner or "[" in inner:
                raise ValueError(f"line {ln}: nested flow collections are not supported")
            parts = _split_flow(inner)
            if s[0] == "[":
                return [Node(self._unquote(p, ln), ln) for p in parts]
            out = {}
            for part in parts:
                colon = _find_colon(part)
                if colon < 0:
                    raise ValueError(f"line {ln}: bad flow mapping entry {part!r}")
                out[self._unquote(part[:colon].strip(), ln)] = Node(
                    self._unquote(part[colon + 1:].strip(), ln), ln)
            return out
        return self._unquote(s, ln)

    @staticmethod
    def _unquote(s, ln):
        if not s or s[0] not in "'\"":
            return s
        q = s[0]
        if len(s) < 2 or s[-1] != q:
            raise ValueError(f"line {ln}: multi-line quoted scalars are not supported")
        body = s[1:-1]
        if q == "'":
            return body.replace("''", "'")
        escapes = {"n": "\n", "t": "\t", '"': '"', "\\": "\\", "/": "/"}
        out, i = [], 0
        while i < len(body):
            if body[i] == "\\" and i + 1 < len(body):
                out.append(escapes.get(body[i + 1], "\\" + body[i + 1]))
                i += 2
            else:
                out.append(body[i])
                i += 1
        return "".join(out)


def _text(node):
    """Scalar text of a node, or '' when missing or not a scalar."""
    if node is not None and isinstance(node.value, str):
        return node.value
    return ""


def _mapping(node):
    return node.value if node is not None and isinstance(node.value, dict) else {}


def _env_of(node):
    """Return (env, env_lines) dicts from an 'env:' node."""
    env, lines = {}, {}
    for key, val in _mapping(node).items():
        env[key] = _text(val)
        lines[key] = val.line
    return env, lines


def parse_workflow(path):
    """Parse one workflow file into a Workflow. Raises ValueError/OSError."""
    path = str(path)
    with open(path, encoding="utf-8") as fh:
        text = fh.read().lstrip("﻿")
    root = _Parser(text).parse()
    top = _mapping(root)
    if not top:
        raise ValueError("top level must be a mapping")

    # The 'on:' section is parsed generically; keep just the trigger names.
    on_node = top.get("on") or top.get("true")
    triggers = []
    if on_node is not None:
        if isinstance(on_node.value, str):
            triggers = [on_node.value] if on_node.value else []
        elif isinstance(on_node.value, dict):
            triggers = list(on_node.value)
        elif isinstance(on_node.value, list):
            triggers = [_text(n) for n in on_node.value]

    wf_env, wf_env_lines = _env_of(top.get("env"))
    jobs = []
    for job_id, job_node in _mapping(top.get("jobs")).items():
        job_map = _mapping(job_node)
        job_env, job_env_lines = _env_of(job_map.get("env"))
        steps_node = job_map.get("steps")
        steps = []
        for i, sn in enumerate(steps_node.value if steps_node and isinstance(steps_node.value, list) else []):
            sm = _mapping(sn)
            step_env, step_env_lines = _env_of(sm.get("env"))
            # Workflow and job env are visible to every step; step env wins.
            env = {**wf_env, **job_env, **step_env}
            env_lines = {**wf_env_lines, **job_env_lines, **step_env_lines}
            with_args, with_lines = {}, {}
            for k, v in _mapping(sm.get("with")).items():
                with_args[k] = _text(v)
                with_lines[k] = v.start or v.line
            run_node = sm.get("run")
            run = _text(run_node) if run_node is not None else None
            uses = _text(sm.get("uses")) or None
            name = _text(sm.get("name")) or uses or f"step {i + 1}"
            step = Step(
                name=name, uses=uses, with_args=with_args, env=env, run=run,
                run_start_line=(run_node.start or run_node.line) if run_node else 0,
                line=sn.line, env_lines=env_lines, with_lines=with_lines,
            )
            step.env_binding = _bind_env(env)
            steps.append(step)
        jobs.append(Job(name=job_id, steps=steps))

    name = _text(top.get("name")) or Path(path).stem
    return Workflow(path=path, name=name, jobs=jobs, triggers=triggers)


# ---------------------------------------------------------------------------
# Secret collection
# ---------------------------------------------------------------------------

_SECRET_RE = re.compile(
    r"\bsecrets\.([A-Za-z_][A-Za-z0-9_-]*)|\bsecrets\[\s*['\"]([^'\"]+)['\"]\s*\]",
    re.IGNORECASE)
_TOJSON_RE = re.compile(r"\btoJSON\(\s*secrets\s*\)", re.IGNORECASE)


def secret_refs_in(text):
    """Secret names referenced in a string; toJSON(secrets) yields '*ALL*'."""
    names = []
    if _TOJSON_RE.search(text):
        names.append(ALL_SECRETS)
    for m in _SECRET_RE.finditer(text):
        names.append(m.group(1) or m.group(2))
    return names


def _bind_env(env):
    """Map env var name -> secret name for values that reference secrets."""
    binding = {}
    for var, value in env.items():
        refs = secret_refs_in(value)
        if refs:
            binding[var] = ALL_SECRETS if ALL_SECRETS in refs else refs[0]
    return binding


def collect_secrets(workflow):
    """Return every SecretRef in the workflow (env, run and with locations)."""
    refs, seen = [], set()

    def add(name, line, where):
        key = (name, line, where)
        if key not in seen:
            seen.add(key)
            refs.append(SecretRef(name, workflow.path, line, where))

    for job in workflow.jobs:
        for step in job.steps:
            for var, value in step.env.items():
                for name in secret_refs_in(value):
                    add(name, step.env_lines.get(var, step.line), "env")
            if step.run:
                for offset, text in enumerate(step.run.split("\n")):
                    for name in secret_refs_in(text):
                        add(name, step.run_start_line + offset, "run")
            for arg, value in step.with_args.items():
                first = step.with_lines.get(arg, step.line)
                for offset, text in enumerate(value.split("\n")):
                    for name in secret_refs_in(text):
                        add(name, first + offset, "with")
    return refs


# ---------------------------------------------------------------------------
# Analysis (filled in by a later chunk)
# ---------------------------------------------------------------------------

_GITHUB_HOSTS = {
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "uploads.github.com",
    "raw.githubusercontent.com",
    "codeload.github.com",
    "ghcr.io",
}

_URL_HOST_RE = re.compile(r"https?://(?:[^/\s@'\"]*@)?([A-Za-z0-9._-]+)", re.I)
_BARE_HOST_RE = re.compile(
    r"\b(?:curl|wget)\b(?:\s+-{1,2}[A-Za-z0-9-]+(?:[ =]\S+)?)*?\s+"
    r"['\"]?([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)", re.I)
_NETWORK_MARKERS = (
    "curl", "wget", "Invoke-WebRequest", "urllib.request.urlopen",
    "requests.post", "requests.get", "requests.put", "http.client",
    "fetch(", "axios.", "http.Post", "http.Get", "client.Do",
)
_SECRET_EXPR_RE = re.compile(r"\$\{\{\s*secrets\.([A-Za-z_][A-Za-z0-9_-]*)\s*\}\}")
_ALL_SECRETS_RE = re.compile(r"\$\{\{\s*toJSON\(\s*secrets\s*\)\s*\}\}", re.I)


def _host_allowed(host):
    return host in _GITHUB_HOSTS or host.endswith(".github.com")


def _host_of(text):
    """First hostname in text (URL or bare curl/wget argument), lowercased, or None."""
    m = _URL_HOST_RE.search(text)
    if m:
        return m.group(1).lower()
    m = _BARE_HOST_RE.search(text)
    if m:
        return m.group(1).lower()
    return None


def _network_call_on(line):
    return any(marker in line for marker in _NETWORK_MARKERS)


def _var_mentions(line, var):
    """True when line refers to shell/env variable var in a common way."""
    esc = re.escape(var)
    if re.search(r"\$" + esc + r"(?![A-Za-z0-9_])", line):
        return True
    if "${" + var + "}" in line:
        return True
    if re.search(r"""['"]""" + esc + r"""['"]""", line):
        return True
    if re.search(r"os\.environ\.get\(\s*['\"]" + esc + r"['\"]", line):
        return True
    if re.search(r"os\.environ\[\s*['\"]" + esc + r"['\"]\s*\]", line):
        return True
    if re.search(r"process\.env\." + esc + r"(?![A-Za-z0-9_])", line):
        return True
    if re.search(r"os\.Getenv\(\s*['\"]" + esc + r"['\"]", line):
        return True
    return False


def _network_findings_for_line(line, lineno, taint, workflow_path, file_label):
    """Findings for tainted vars used on a line that makes a network call."""
    out = []
    if not _network_call_on(line):
        return out
    host = _host_of(line)
    if host is not None and _host_allowed(host):
        return out
    sink = host if host else "network call (target host not visible on this line)"
    for var, secret in taint.items():
        if not _var_mentions(line, var):
            continue
        severity = "CRITICAL" if secret in (ALL_SECRETS, "GITHUB_TOKEN") else "HIGH"
        out.append(Finding(
            workflow_path=workflow_path,
            file=file_label,
            line=lineno,
            secret=secret,
            sink=sink,
            severity=severity,
            message=f"secret {secret} reaches {sink}, review it",
        ))
    return out


_ENCODERS = (
    ("base64", re.compile(
        r"\bbase64\b(?![^|;&\n]*\s(?:-d|-D|--decode)\b)|\bbtoa\s*\(")),
    ("hex", re.compile(
        r"\bxxd\b(?![^|;&\n]*\s-r\b)|\bod\b[^|;&\n]*-t\s*x1\b"
        r"|\bprintf\s+['\"]?%0?2[xX]|\bbinascii\.hexlify\b"
        r"|\bhex\.EncodeToString\b|toString\(\s*['\"]hex['\"]")),
    ("gzip", re.compile(r"\bgzip\b(?![^|;&\n]*\s(?:-d|--decompress)\b)")),
    ("rev", re.compile(r"(?:^|[|;&(`])\s*rev\b")),
    ("rot13", re.compile(r"\btr\s+['\"]?A-Za-z['\"]?\s+['\"]?N-ZA-Mn-za-m")),
    ("url", re.compile(r"\bjq\b[^|;&\n]*@uri|\burllib\.parse\.quote(?:_plus)?\b")),
)
_ASSIGN_RE = re.compile(
    r"""^\s*(?:export\s+|local\s+|readonly\s+)?([A-Za-z_][A-Za-z0-9_]*)="""
    r"""["']?(?:\$\((.*)\)|`(.*)`)["']?\s*(?:#.*)?$""")
_PRINT_RE = re.compile(
    r"\b(?:echo|printf|print)\b|console\.(?:log|info|warn|error)\b"
    r"|\bfmt\.Print\w*|\blog\.(?:Print|Fatal|Panic)\w*")
_TO_FILE_RE = re.compile(r"(?<![0-9&>])>{1,2}(?!&)\s*[^\s&|]")
_FD_DUP_RE = re.compile(r"\d*>&\d+")
_SEGMENT_SPLIT_RE = re.compile(r"\|\||&&|[|;&\n`()]")
_LEAD_KW_RE = re.compile(r"^(?:then|do|else|\{)\s+")
_ENV_DUMP_RE = re.compile(
    r"^(?:sudo\s+)?(?:env(?:\s+-0)?|printenv(?:\s+-0)?|set|export\s+-p|compgen\s+-e)$")
_PRINTENV_RE = re.compile(r"^(?:sudo\s+)?printenv\s+(.+)$")


def _encoder_in(text):
    """Name of the first encoder used in text, or None."""
    for name, rx in _ENCODERS:
        if rx.search(text):
            return name
    return None


def _encoded_log_findings(line, lineno, taint, encoded, workflow_path, file_label):
    """Findings for an encoded tainted value printed to the log.

    Assignments such as ENC=$(echo "$TOKEN" | base64) are recorded in the
    per-step `encoded` dict (var -> (secret, encoder)) and produce no finding.
    """
    out = []
    enc = _encoder_in(line)
    m = _ASSIGN_RE.match(line)
    if m:
        var = m.group(1)
        body = m.group(2) if m.group(2) is not None else m.group(3)
        body_enc = _encoder_in(body)
        source = None  # (secret, encoder carried by an already encoded var)
        for tvar, secret in taint.items():
            if _var_mentions(body, tvar):
                source = (secret, None)
                break
        if source is None:
            for evar, (secret, prior) in encoded.items():
                if _var_mentions(body, evar):
                    source = (secret, prior)
                    break
        new_enc = body_enc or (source[1] if source else None)
        if source and new_enc:
            encoded[var] = (source[0], new_enc)
        else:
            encoded.pop(var, None)
        return out
    if not _PRINT_RE.search(line) or _network_call_on(line) or _TO_FILE_RE.search(line):
        return out
    hits = {}  # secret -> encoder
    if enc:
        for tvar, secret in taint.items():
            if _var_mentions(line, tvar):
                hits.setdefault(secret, enc)
    for evar, (secret, prior) in encoded.items():
        if _var_mentions(line, evar):
            hits.setdefault(secret, enc or prior)
    for secret, name in hits.items():
        sink = f"log ({name}-encoded)"
        out.append(Finding(
            workflow_path=workflow_path, file=file_label, line=lineno,
            secret=secret, sink=sink, severity="HIGH",
            message=f"secret {secret} reaches {sink}, review it"))
    return out


def _env_dump_secret(line, binding):
    """Secret name exposed by an environment dump command on line, or None."""
    default = ALL_SECRETS if ALL_SECRETS in binding.values() else next(iter(binding.values()))
    for seg in _SEGMENT_SPLIT_RE.split(_FD_DUP_RE.sub("", line)):
        seg = _LEAD_KW_RE.sub("", seg.strip())
        if _ENV_DUMP_RE.match(seg):
            return default
        m = _PRINTENV_RE.match(seg)
        if m:
            for name in m.group(1).split():
                if name in binding:
                    return binding[name]
    return None


def _env_dump_findings(line, lineno, binding, workflow_path, file_label,
                       detect=_env_dump_secret):
    """Findings for an env dump in a step whose env holds a secret binding."""
    if not binding:
        return []
    secret = detect(line, binding)
    if secret is None:
        return []
    severity = "CRITICAL" if secret == ALL_SECRETS else "HIGH"
    if _network_call_on(line):
        host = _host_of(line)
        if host is not None and _host_allowed(host):
            return []
        base = host if host else "network call (target host not visible on this line)"
        sink = f"{base} (environment dump)"
    else:
        if _TO_FILE_RE.search(line):
            return []
        sink = "log (environment dump)"
    return [Finding(
        workflow_path=workflow_path, file=file_label, line=lineno,
        secret=secret, sink=sink, severity=severity,
        message=f"secrets in step environment reach {sink}, review it")]


_SCRIPT_EXTS = (".py", ".sh", ".js", ".ts", ".go")
_MAX_SCRIPT_BYTES = 200 * 1024
_MAX_SCRIPTS_PER_STEP = 10
_MAX_GO_TEST_FILES = 20
_REF_SPLIT_RE = re.compile(r"""[\s'"`;|&()<>=,]+""")
_WORKSPACE_RE = re.compile(
    r"\$\{\{\s*github\.workspace\s*\}\}|\$\{GITHUB_WORKSPACE\}|\$GITHUB_WORKSPACE\b")
_GO_TEST_RE = re.compile(r"\bgo\s+test\b(.*)$")
_GO_CMD_SPLIT_RE = re.compile(r"&&|\|\||[|;&]")
_GO_VALUE_FLAGS = {
    "-run", "-count", "-timeout", "-tags", "-bench", "-cpu", "-p", "-parallel",
    "-coverprofile", "-covermode", "-coverpkg", "-ldflags", "-mod", "-o", "-vet",
    "-shuffle", "-benchtime", "-skip", "-outputdir", "-gcflags", "-exec",
}
_SCRIPT_ASSIGN_RE = re.compile(
    r"^\s*(?:(?:const|let|var|export|final)\s+)?"
    r"([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*(?::=|=)(?!=)\s*(.+)$")
_ARROW_RE = re.compile(r"=>|->|<-")
_PY_DUMP_RE = re.compile(
    r"\bos\.environ\b(?!\s*\[)(?!\s*\.\s*(?:get|setdefault|pop|keys)\b)")
_JS_DUMP_RE = re.compile(
    r"(?<!Object\.keys\()\bprocess\.env\b(?!\s*\.\s*[A-Za-z_])(?!\s*\[)")
_GO_DUMP_RE = re.compile(r"(?<!len\()\bos\.Environ\(\)")
_COMMENT_PREFIX = {
    ".py": ("#",), ".sh": ("#",),
    ".js": ("//", "/*", "*"), ".ts": ("//", "/*", "*"), ".go": ("//", "/*", "*"),
}


def _script_env_dump_secret(line, binding):
    """Secret exposed by an os.environ / process.env / os.Environ dump that is
    printed or sent over the network on line, or None."""
    if not (_PY_DUMP_RE.search(line) or _JS_DUMP_RE.search(line)
            or _GO_DUMP_RE.search(line)):
        return None
    if not (_PRINT_RE.search(line) or _network_call_on(line)):
        return None
    return ALL_SECRETS if ALL_SECRETS in binding.values() else next(iter(binding.values()))


def _rewrite_known_vars(line, names):
    """Mark bare identifiers of tracked script variables as $name for matching."""
    if not names:
        return line
    alt = "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))
    return re.sub(
        r"""(?<![\w$.'"])(""" + alt + r""")(?![\w'"])(?!\s*\()""", r"$\1", line)


def _analyze_lines(lines, taint, binding, workflow_path, file_label,
                   lang="shell", inline=False):
    """Run the NETWORK / ENCODED-LOG / WHOLE-DUMP detectors over (lineno, text) lines.

    taint maps var name -> secret name and binding is the step env binding.
    lang is "shell" for run blocks and .sh files; scripts in other languages
    also track variables assigned from tainted values. inline=True adds the
    secret expressions found on each line (run blocks only).
    """
    findings = []
    encoded = {}  # var -> (secret name, encoder)
    derived = {}  # script variables holding a tainted value -> secret name
    script = lang != "shell"
    for lineno, text in lines:
        if script:
            text = _ARROW_RE.sub("  ", text)
            line = _rewrite_known_vars(text, set(derived) | set(encoded))
        else:
            line = text
        line_taint = dict(taint)
        line_taint.update(derived)
        if inline:
            # Inline expressions on the line taint the line directly.
            for name in _SECRET_EXPR_RE.findall(text):
                line_taint.setdefault(name, name)
            if _ALL_SECRETS_RE.search(text):
                line_taint.setdefault("toJSON(secrets)", ALL_SECRETS)
            line = _expand_inline(line)
        # A toJSON(secrets) value (inline or env-bound) is ALL_SECRETS, so the
        # network rule yields CRITICAL for it. Deliberate choice: toJSON(secrets)
        # used only to count keys (jq length, jq 'keys | length') reaches no log
        # or network sink on that line, so no rule fires and nothing is reported.
        findings.extend(_network_findings_for_line(
            line, lineno, line_taint, workflow_path, file_label))
        findings.extend(_encoded_log_findings(
            line, lineno, line_taint, encoded, workflow_path, file_label))
        findings.extend(_env_dump_findings(
            line, lineno, binding, workflow_path, file_label,
            detect=_script_env_dump_secret if script else _env_dump_secret))
        if script:
            m = _SCRIPT_ASSIGN_RE.match(line)
            if m:
                names = [n.strip() for n in m.group(1).split(",")]
                body = m.group(2)
                source = None
                for tvar, secret in line_taint.items():
                    if _var_mentions(body, tvar):
                        source = secret
                        break
                if source is None:
                    for evar, (secret, _prior) in encoded.items():
                        if _var_mentions(body, evar):
                            source = secret
                            break
                body_enc = _encoder_in(body)
                for n in names:
                    if n == "_":
                        continue
                    if source is None:
                        derived.pop(n, None)
                        encoded.pop(n, None)
                        continue
                    derived[n] = source
                    if body_enc:
                        encoded[n] = (source, body_enc)
    return findings


def _lang_of(path):
    return "shell" if os.path.splitext(path)[1].lower() == ".sh" else "script"


def _script_refs(run_text):
    """Relative script paths named in a run block, in order of appearance."""
    refs = []
    for raw in run_text.split("\n"):
        line = _WORKSPACE_RE.sub(".", raw)
        for tok in _REF_SPLIT_RE.split(line):
            if (not tok or "://" in tok or "$" in tok or "{" in tok or "*" in tok
                    or tok.startswith(("-", "/", "~"))):
                continue
            if not tok.lower().endswith(_SCRIPT_EXTS):
                continue
            while tok.startswith("./"):
                tok = tok[2:]
            if tok and tok not in refs:
                refs.append(tok)
    return refs


def _go_test_dirs(run_text):
    """(directory, recursive) pairs targeted by go test commands in a run block."""
    out = []
    for raw in run_text.split("\n"):
        m = _GO_TEST_RE.search(_WORKSPACE_RE.sub(".", raw))
        if not m:
            continue
        rest = _GO_CMD_SPLIT_RE.split(m.group(1))[0]
        toks = [t for t in _REF_SPLIT_RE.split(rest) if t]
        targets, skip = [], False
        for tok in toks:
            if skip:
                skip = False
                continue
            if tok.startswith("-"):
                skip = tok in _GO_VALUE_FLAGS
                continue
            if "$" in tok or "{" in tok or tok.startswith(("/", "~")):
                continue
            targets.append(tok)
        if not targets:
            targets = ["."]
        for tok in targets:
            recursive = tok.endswith("...")
            if recursive:
                tok = tok[:-3].rstrip("/")
            while tok.startswith("./"):
                tok = tok[2:]
            pair = (tok or ".", recursive)
            if pair not in out:
                out.append(pair)
    return out


def _read_repo_file(root, rel, followed):
    """(label, content) for a readable UTF-8 file inside root, else None.

    followed holds resolved paths already read for this workflow.
    """
    full = os.path.realpath(os.path.join(root, rel))
    if full != root and not full.startswith(root + os.sep):
        return None
    if full in followed or not os.path.isfile(full):
        return None
    try:
        if os.path.getsize(full) > _MAX_SCRIPT_BYTES:
            return None
        with open(full, "rb") as fh:
            content = fh.read().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    followed.add(full)
    label = os.path.relpath(full, root).replace(os.sep, "/")
    return label, content


def _go_test_files(root, run_text):
    """Relative *_test.go paths under the directories go test targets."""
    found = []
    for rel_dir, recursive in _go_test_dirs(run_text):
        base = os.path.realpath(os.path.join(root, rel_dir))
        if base != root and not base.startswith(root + os.sep):
            continue
        if not os.path.isdir(base):
            continue
        if recursive:
            walker = os.walk(base)
        else:
            try:
                walker = [(base, [], sorted(os.listdir(base)))]
            except OSError:
                continue
        for dirpath, dirnames, filenames in walker:
            dirnames[:] = sorted(d for d in dirnames
                                 if d not in (".git", "vendor", "node_modules"))
            for name in sorted(filenames):
                if name.endswith("_test.go"):
                    rel = os.path.relpath(os.path.join(dirpath, name), root)
                    if rel not in found:
                        found.append(rel)
                if len(found) >= _MAX_GO_TEST_FILES:
                    return found
    return found


def _analyze_script_text(label, content, taint, binding, workflow_path):
    prefixes = _COMMENT_PREFIX[os.path.splitext(label)[1].lower()]
    lines = [(i, t) for i, t in enumerate(content.split("\n"), start=1)
             if not t.lstrip().startswith(prefixes)]
    return _analyze_lines(lines, taint, binding, workflow_path, label,
                          lang=_lang_of(label))


_REDIR_FILE_RE = re.compile(r"(?<![0-9&>])>{1,2}(?!&)\s*([^\s&|;<>()]+)")
_TEE_FILE_RE = re.compile(r"\btee\s+(?:-[A-Za-z]+\s+)*([^\s&|;<>()]+)")
_REDIR_STRIP_RE = re.compile(
    r"(?<![0-9&>])>{1,2}(?!&)\s*[^\s&|;<>()]+|\btee\s+(?:-[A-Za-z]+\s+)*[^\s&|;<>()]+")
_ARTIFACT_SINK = "artifact upload (actions/upload-artifact)"
_OIDC_SECRET = "OIDC token"
_OIDC_URL_RE = re.compile(r"\$\{?ACTIONS_ID_TOKEN_REQUEST_URL\}?")
_OIDC_AUD_RE = re.compile(r"""audience=([^&\s'"\\]+)""", re.I)
_OIDC_UNKNOWN_AUD = "unknown audience"


def _logical_lines(step):
    """(first physical lineno, text) for each run line, joining backslash continuations."""
    out = []
    buf = None
    start = step.run_start_line
    for offset, text in enumerate(step.run.split("\n")):
        if buf is None:
            start = step.run_start_line + offset
            buf = ""
        stripped = text.rstrip()
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
            continue
        out.append((start, buf + text))
        buf = None
    if buf is not None:
        out.append((start, buf))
    return out


def _clean_path(text):
    text = text.strip().strip("'\"")
    while text.startswith("./"):
        text = text[2:]
    return text


def _redirect_targets(line):
    """Files written by > / >> / tee on line, as written (quotes stripped)."""
    found = []
    for rx in (_REDIR_FILE_RE, _TEE_FILE_RE):
        for m in rx.finditer(line):
            target = _clean_path(m.group(1))
            if target and not target.startswith("/dev/") and target not in found:
                found.append(target)
    return found


def _dump_content_secret(clean, line_taint, encoded, binding):
    """Secret carried by line content (redirect already stripped), or None."""
    if binding:
        secret = _env_dump_secret(clean, binding)
        if secret is not None:
            return secret
    for evar, (secret, _enc) in encoded.items():
        if _var_mentions(clean, evar):
            return secret
    for tvar, secret in line_taint.items():
        if _var_mentions(clean, tvar):
            return secret
    return None


def _path_names_file(path_value, target):
    """True when an upload-artifact path: value names target (exact or path component)."""
    want = "/" + _clean_path(target).strip("/") + "/"
    for raw in str(path_value).split("\n"):
        entry = _clean_path(raw)
        if not entry or entry.startswith("!"):
            continue
        if want in "/" + entry.strip("/") + "/":
            return True
    return False


def _artifact_findings(step, redirected, workflow_path):
    """Findings for an upload-artifact step naming a file that got a secret dump."""
    if not (step.uses or "").lower().startswith("actions/upload-artifact"):
        return []
    path_value = step.with_args.get("path")
    if not path_value:
        return []
    out = []
    for target, secret in redirected.items():
        if _path_names_file(path_value, target):
            out.append(Finding(
                workflow_path=workflow_path, file=workflow_path, line=step.line,
                secret=secret, sink=_ARTIFACT_SINK, severity="MEDIUM",
                message=f"secret {secret} reaches {_ARTIFACT_SINK}, review it"))
    return out


def _scan_run_step(step, redirected, workflow_path):
    """ARTIFACT redirect tracking and OIDC token tracking for one run step.

    redirected (file -> secret, per job) is updated in place. OIDC taint and
    encoded vars are kept per step.

    A plain print of an OIDC token to the log is out of scope for Day 1: only
    a token reaching a non-GitHub host is reported.
    """
    findings = []
    binding = step.env_binding
    encoded = {}
    oidc = {}  # var -> audience string
    for lineno, text in _logical_lines(step):
        line_taint = dict(binding)
        for name in _SECRET_EXPR_RE.findall(text):
            line_taint.setdefault(name, name)
        if _ALL_SECRETS_RE.search(text):
            line_taint.setdefault("toJSON(secrets)", ALL_SECRETS)
        line = _expand_inline(text)

        # ARTIFACT: record files that receive a secret-bearing dump.
        targets = _redirect_targets(line)
        if targets and not _network_call_on(line):
            secret = _dump_content_secret(
                _REDIR_STRIP_RE.sub("", line), line_taint, encoded, binding)
            if secret is not None:
                for target in targets:
                    redirected.setdefault(target, secret)
        _encoded_log_findings(line, lineno, line_taint, encoded, workflow_path, workflow_path)

        # OIDC: token requests, capture and later use.
        if _network_call_on(line) and _OIDC_URL_RE.search(line) and "audience" in line.lower():
            m = _OIDC_AUD_RE.search(line)
            audience = m.group(1) if m else _OIDC_UNKNOWN_AUD
            am = _ASSIGN_RE.match(line)
            if am:
                oidc[am.group(1)] = audience
            else:
                rest = _OIDC_AUD_RE.sub("", line)  # audience may itself be a URL
                for host in _URL_HOST_RE.findall(rest):
                    host = host.lower()
                    if _host_allowed(host):
                        continue
                    sink = f"{host} (OIDC token)"
                    findings.append(Finding(
                        workflow_path=workflow_path, file=workflow_path, line=lineno,
                        secret=_OIDC_SECRET, sink=sink, severity="MEDIUM",
                        message=f"secret {_OIDC_SECRET} (audience {audience}) "
                                f"reaches {sink}, review it"))
            continue
        am = _ASSIGN_RE.match(line)
        if am:
            body = am.group(2) if am.group(2) is not None else am.group(3)
            src = next((oidc[v] for v in oidc if _var_mentions(body, v)), None)
            if src is not None:
                oidc[am.group(1)] = src
            else:
                oidc.pop(am.group(1), None)
            continue
        if not oidc or not _network_call_on(line):
            continue
        host = _host_of(line)
        if host is not None and _host_allowed(host):
            continue
        base = host if host else "network call (target host not visible on this line)"
        sink = f"{base} (OIDC token)"
        for var, audience in oidc.items():
            if _var_mentions(line, var):
                findings.append(Finding(
                    workflow_path=workflow_path, file=workflow_path, line=lineno,
                    secret=_OIDC_SECRET, sink=sink, severity="MEDIUM",
                    message=f"secret {_OIDC_SECRET} (audience {audience}) "
                            f"reaches {sink}, review it"))
    return findings


def analyze_workflow(workflow, repo_root):
    """Return a list of Finding for one workflow."""
    findings = []
    followed = set()  # resolved script paths already analyzed in this workflow
    root = os.path.realpath(repo_root) if repo_root else None
    for job in workflow.jobs:
        redirected = {}  # file path as written -> secret name, for this job
        for step in job.steps:
            findings.extend(_artifact_findings(step, redirected, workflow.path))
            if not step.run:
                continue
            findings.extend(_scan_run_step(step, redirected, workflow.path))
            lines = [(step.run_start_line + offset, text)
                     for offset, text in enumerate(step.run.split("\n"))]
            findings.extend(_analyze_lines(
                lines, step.env_binding, step.env_binding,
                workflow.path, workflow.path, inline=True))
            if root is None:
                continue
            # Env bindings plus inline secret expressions carry into called scripts.
            script_taint = dict(step.env_binding)
            for name in _SECRET_EXPR_RE.findall(step.run):
                script_taint.setdefault(name, name)
            if _ALL_SECRETS_RE.search(step.run):
                script_taint.setdefault("toJSON(secrets)", ALL_SECRETS)
            refs = _script_refs(step.run)[:_MAX_SCRIPTS_PER_STEP]
            if _GO_TEST_RE.search(step.run):
                refs.extend(_go_test_files(root, step.run))
            for rel in refs:
                got = _read_repo_file(root, rel, followed)
                if got is None:
                    continue
                label, content = got
                findings.extend(_analyze_script_text(
                    label, content, script_taint, step.env_binding, workflow.path))
    seen = set()
    unique = []
    for f in findings:
        key = (f.file, f.line, f.secret, f.sink, f.severity)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def _expand_inline(text):
    """Rewrite inline secret expressions as $NAME / $ALL markers for matching."""
    text = _SECRET_EXPR_RE.sub(lambda m: "$" + m.group(1), text)
    return _ALL_SECRETS_RE.sub("$toJSON(secrets)", text)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def discover_workflows(path):
    """Workflow files under path, or [path] when it is itself a file."""
    p = Path(path)
    if p.is_file():
        return [p]
    wf_dir = p / ".github" / "workflows"
    if not wf_dir.is_dir():
        return []
    return sorted(f for f in wf_dir.iterdir()
                  if f.is_file() and f.suffix in (".yml", ".yaml"))


def _repo_root(scan_path, wf_file):
    """Repo root: the scan dir, or the parent of '.github' for a single file."""
    p = Path(scan_path)
    if p.is_dir():
        return p
    for parent in wf_file.resolve().parents:
        if parent.name == ".github":
            return parent.parent
    return wf_file.resolve().parent


def _summary(n_workflows, findings):
    counts = {sev: 0 for sev in SEVERITIES}
    for f in findings:
        counts[f.severity] += 1
    return {"workflows": n_workflows, "findings": len(findings), "by_severity": counts}


def _summary_line(summary):
    c = summary["by_severity"]
    parts = ", ".join(f"{sev} {c[sev]}" for sev in SEVERITIES)
    return (f"cileak: {summary['workflows']} workflow(s) scanned, "
            f"{summary['findings']} finding(s) ({parts})")


def cmd_scan(args):
    scan_path = Path(args.path)
    if not scan_path.exists():
        print(f"cileak: path not found: {args.path}", file=sys.stderr)
        return 2

    files = discover_workflows(scan_path)
    errors = False
    grouped = []  # (workflow path, findings)
    for wf_file in files:
        try:
            workflow = parse_workflow(wf_file)
        except (OSError, UnicodeDecodeError) as exc:
            print(f"cileak: cannot read {wf_file}: {exc}", file=sys.stderr)
            errors = True
            continue
        except ValueError as exc:
            print(f"cileak: {wf_file}: YAML parse error: {exc}", file=sys.stderr)
            errors = True
            continue
        found = analyze_workflow(workflow, _repo_root(scan_path, wf_file))
        found.sort(key=lambda f: (SEVERITY_RANK.get(f.severity, 99), f.line))
        grouped.append((workflow.path, found))
    if errors:
        return 2

    findings = [f for _, found in grouped for f in found]
    summary = _summary(len(files), findings)

    if args.json:
        if args.quiet:
            if findings:
                print(json.dumps({"summary": summary}, indent=2))
        else:
            print(json.dumps({"findings": [asdict(f) for f in findings],
                              "summary": summary}, indent=2))
    elif args.quiet:
        print(_summary_line(summary))
    else:
        for wf_path, found in grouped:
            if not found:
                continue
            print(f"== {wf_path}")
            for f in found:
                print(f"{f.severity} {f.file}:{f.line} {f.secret} -> {f.sink}: {f.message}")
        print(_summary_line(summary))

    blocking = any(SEVERITY_RANK[f.severity] <= SEVERITY_RANK["HIGH"] for f in findings)
    if blocking or (args.strict and findings):
        return 1
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="cileak",
        description="Audit GitHub Actions workflows for secret exfiltration flows.")
    parser.add_argument("--version", action="version", version=f"cileak {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan workflows under a path")
    scan.add_argument("path", nargs="?", default=".",
                      help="repo directory or a single workflow file (default: .)")
    scan.add_argument("--json", action="store_true", help="print findings as JSON")
    scan.add_argument("--quiet", action="store_true", help="print only the summary")
    scan.add_argument("--strict", action="store_true",
                      help="exit 1 on any finding, not just HIGH or above")
    scan.set_defaults(func=cmd_scan)
    return parser


def main(argv=None):
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse exits 0 for --version, 2 for usage errors
        return exc.code if isinstance(exc.code, int) else 2
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
