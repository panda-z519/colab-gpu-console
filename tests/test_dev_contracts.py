"""项目开发契约机器守卫（Harness Engineering 自动化防回归）。

将 AGENTS.md 与 docs/dev-contracts.md 中的核心硬红线转化为可执行静态/结构校验，
失败信息自带具体修复指引与对应契约章节，形成 AI 与人类共享的自动纠偏闭环。
"""

import ast
import builtins
import pathlib
import re
import symtable
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent

# 仅批准的 requirements.txt 顶层包集合（锁定精确版本 ==）
APPROVED_REQUIREMENTS = frozenset({
    "google-colab-cli",
    "keyring",
    "keyrings.alt",
})

# 允许由 requirements.txt 及其已知传递依赖按需导入的外部顶层模块
APPROVED_EXTERNAL_IMPORTS = {
    "app/server.py": frozenset({"colab_cli", "google_auth_oauthlib", "keyring"}),
    "app/account_pool.py": frozenset({"colab_cli", "keyring"}),
    "scripts/ninfer/colab_api_assign.py": frozenset({"colab_cli"}),
}

# 必须 100% 仅使用 Python 标准库与仓内模块（零第三方导入）的核心文件
STRICT_STDLIB_ONLY_FILES = (
    "app/console_auth.py",
    "app/engine_capabilities.py",
    "app/gateway.py",
    "app/github_star.py",
    "app/model_catalog.py",
    "app/timing_history.py",
    "app/token_usage.py",
    "app/updater.py",
)

# 必须支持通过 COLAB_PRIVATE_DIR 环境变量覆盖私有目录的核心运行时入口
PRIVATE_DIR_AWARE_FILES = (
    "app/server.py",
    "app/account_pool.py",
    "app/github_star.py",
    "app/timing_history.py",
    "app/token_usage.py",
    "scripts/dev-local.sh",
    "scripts/deploy-update.sh",
    "scripts/ninfer/daily-window.sh",
    "scripts/ninfer/deploy-unified.sh",
    "scripts/ninfer/acquire-gpu.sh",
    "scripts/ninfer/keepalive.sh",
    "scripts/ninfer/slot_orchestrator.py",
    "scripts/ninfer/slot_worker.py",
    "scripts/ninfer/colab_api_assign.py",
    "scripts/ninfer/prepare_drive_token.py",
)

# Colab 容器远端执行脚本（严禁安装或运行 rclone）
REMOTE_COLAB_SCRIPTS = (
    "scripts/ninfer/deploy-unified-remote.sh",
    "scripts/ninfer/restore_cache.py",
    "scripts/ninfer/supervise.py",
)

AGENTS_MAX_LINES = 150

_REMOTE_RCLONE_FORBIDDEN_RE = re.compile(
    r"(?:"
    r"apt-get\s+[^\n#]*\binstall\b[^\n#]*\brclone\b"
    r"|downloads\.rclone\.org"
    r"|rclone\.org/install\.sh"
    r"|(?:^|[;&|]\s*|&&\s*|\|\|\s*|\bsudo\s+|(?:[A-Za-z_][A-Za-z0-9_]*=\S+\s+)+)(?:/[\w./-]*/)?rclone\s+"
    r"(?:copy|sync|ls|lsjson|about|mount|config|authorize|move|check)\b"
    r"|[\[(]\s*['\"](?:/[\w./-]*/)?rclone['\"]\s*,\s*['\"](?:copy|sync|ls|lsjson|about|mount|config|authorize|move|check)['\"]"
    r")",
    re.I | re.M,
)

_SECRET_OR_LOCAL_PATH_PATTERNS = (
    ("macOS 个人绝对路径", re.compile("/" + r"Users/[A-Za-z0-9._-]+/")),
    ("GitHub 个人访问令牌", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("疑似真实 OpenAI/API 密钥", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("疑似真实 Hugging Face 令牌", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
)

_EXTERNAL_WEB_ASSET_RE = re.compile(
    r"""(?:<script\b[^>]*\bsrc\s*=\s*["'](?:https?:)?//"""
    r"""|<link\b[^>]*\bhref\s*=\s*["'](?:https?:)?//"""
    r"""|@import\s+(?:url\(\s*)?["'](?:https?:)?//)""",
    re.I | re.S,
)

_MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
_MD_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")


def _local_module_names():
    return (
        {p.stem for p in (ROOT / "app").glob("*.py")}
        | {p.stem for p in (ROOT / "scripts" / "ninfer").glob("*.py")}
    )


def _strip_fenced_code_blocks(md_text):
    """移除 Markdown 三反引号代码围栏内容，避免把示例片段误判为真实链接或标题。"""
    out = []
    in_fence = False
    for line in md_text.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            out.append(line)
    return "\n".join(out)


def _gfm_heading_slugs(md_text):
    """按 GitHub Flavored Markdown 规则提取文档所有标题锚点集合。"""
    cleaned = _strip_fenced_code_blocks(md_text)
    slugs = set()
    counts = {}
    for line in cleaned.splitlines():
        m = _MD_HEADING_RE.match(line)
        if not m:
            continue
        raw = m.group(2).strip().lower()
        # 移除行内反引号与标点（保留中文、字母、数字、空格与连字符）
        raw = raw.replace("`", "")
        slug = re.sub(r"[^\w\u4e00-\u9fff -]", "", raw)
        slug = re.sub(r" ", "-", slug)
        if slug in counts:
            counts[slug] += 1
            slugs.add(f"{slug}-{counts[slug]}")
        else:
            counts[slug] = 0
            slugs.add(slug)
    return slugs


def find_disallowed_imports(source_text, rel_path, local_mods=None):
    """静态检查 Python 源码中的非标准库导入，返回不允许的顶层模块名列表。"""
    stdlib = set(sys.stdlib_module_names)
    mods = _local_module_names() if local_mods is None else set(local_mods)
    allowed_ext = APPROVED_EXTERNAL_IMPORTS.get(rel_path, frozenset())
    if rel_path in STRICT_STDLIB_ONLY_FILES:
        allowed_ext = frozenset()

    tree = ast.parse(source_text, filename=rel_path)
    disallowed = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top not in stdlib and top not in mods and top not in allowed_ext:
                    disallowed.add(top)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            top = node.module.split(".")[0]
            if top not in stdlib and top not in mods and top not in allowed_ext:
                disallowed.add(top)
    return sorted(disallowed)


def find_undefined_names(source_text, rel_path="<memory>"):
    """基于 Python 标准库 symtable 的全作用域未定义名称检查（精确覆盖推导式、lambda、嵌套类/函数与 global/nonlocal）。"""
    builtin_names = set(dir(builtins)) | {
        "__file__",
        "__name__",
        "__doc__",
        "__package__",
        "__spec__",
        "__builtins__",
        "__cached__",
        "__loader__",
        "__annotations__",
        "__conditional_annotations__",
        "__class__",
        "__classdict__",
        "__debug__",
    }
    root_tbl = symtable.symtable(source_text, rel_path, "exec")

    module_defined = set(builtin_names)
    for sym in root_tbl.get_symbols():
        if sym.is_assigned() or sym.is_imported() or sym.is_namespace():
            module_defined.add(sym.get_name())

    def _collect_global_assigns(tbl):
        for child in tbl.get_children():
            for sym in child.get_symbols():
                if sym.is_declared_global() and (sym.is_assigned() or sym.is_imported()):
                    module_defined.add(sym.get_name())
            _collect_global_assigns(child)

    _collect_global_assigns(root_tbl)
    findings = []

    def _walk(tbl):
        scope_name = tbl.get_name()
        for sym in tbl.get_symbols():
            name = sym.get_name()
            if name in module_defined or (name.startswith("__") and name.endswith("__")):
                continue
            if not sym.is_referenced():
                continue
            if sym.is_parameter() or sym.is_local() or sym.is_free() or sym.is_imported() or sym.is_assigned() or sym.is_namespace():
                continue
            if sym.is_global():
                findings.append((tbl.get_lineno(), scope_name, name))
        for child in tbl.get_children():
            _walk(child)

    _walk(root_tbl)
    return findings


def find_remote_rclone_violations(text):
    """检测远端 Colab 脚本中是否包含安装或运行 rclone 的语句（支持反斜杠续行，忽略纯注释行）。"""
    # 先合并 Shell 反斜杠续行，避免 apt-get install -y \\\n  rclone 漏报
    joined_lines = []
    buf = ""
    start_line = 1
    for lineno, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not buf:
            if not stripped or stripped.startswith("#"):
                continue
            start_line = lineno
        if raw.rstrip().endswith("\\"):
            buf = (buf + " " + raw.rstrip()[:-1].strip()).strip()
        else:
            combined = (buf + " " + stripped).strip() if buf else stripped
            joined_lines.append((start_line, combined))
            buf = ""
    if buf:
        joined_lines.append((start_line, buf))

    violations = []
    for lineno, stmt in joined_lines:
        if _REMOTE_RCLONE_FORBIDDEN_RE.search(stmt):
            violations.append((lineno, stmt))
    return violations


def find_secret_or_local_path_leaks(text):
    """检测生产代码/脚本/文档中是否残留个人绝对路径或高置信度密钥特征。"""
    hits = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for label, pattern in _SECRET_OR_LOCAL_PATH_PATTERNS:
            if pattern.search(line):
                hits.append((lineno, label))
    return hits


def find_external_web_assets(html_text):
    """全量检测 HTML/CSS 是否引用了外部 http(s) 或协议相对 // 脚本/样式资源（支持跨行标签）。"""
    hits = []
    for m in _EXTERNAL_WEB_ASSET_RE.finditer(html_text):
        lineno = html_text.count("\n", 0, m.start()) + 1
        snippet = re.sub(r"\s+", " ", m.group(0)).strip()
        hits.append((lineno, snippet))
    return hits


def find_broken_doc_links(doc_path, text=None):
    """检测 Markdown 文件中的相对路径链接与 #锚点是否指向真实文件与有效标题（跳过代码围栏）。"""
    content = doc_path.read_text(encoding="utf-8") if text is None else text
    cleaned_doc = _strip_fenced_code_blocks(content)
    broken = []
    slug_cache = {}
    for raw_target in _MD_LINK_RE.findall(cleaned_doc):
        # 兼容 Markdown 可选链接标题：[text](path "title")
        target = raw_target.strip().split()[0].strip("<>") if raw_target.strip() else ""
        if not target or target.startswith(("http://", "https://", "mailto:", "file://")):
            continue
        if "#" in target:
            path_part, anchor_part = target.split("#", 1)
        else:
            path_part, anchor_part = target, ""

        resolved = doc_path.resolve() if not path_part else (doc_path.parent / path_part).resolve()
        if not resolved.exists():
            broken.append(target)
            continue
        if anchor_part and resolved.is_file() and resolved.suffix.lower() == ".md":
            if resolved not in slug_cache:
                slug_cache[resolved] = _gfm_heading_slugs(resolved.read_text(encoding="utf-8"))
            if anchor_part.lower() not in slug_cache[resolved]:
                broken.append(target)
    return broken


_PYTHON_MODULE_MAGIC_NAMES = frozenset({
    "__file__",
    "__name__",
    "__doc__",
    "__package__",
    "__spec__",
    "__annotations__",
    "__loader__",
    "__cached__",
    "__builtins__",
    "__dict__",
})


def find_undefined_names_in_python(src, filename="<memory>"):
    """静态扫描 Python 源码中函数/方法体内的未定义标识符引用，提前拦截 NameError。"""
    tree = ast.parse(src, filename=filename)
    mod_names = set(dir(builtins)) | set(_PYTHON_MODULE_MAGIC_NAMES)

    def _collect_target_names(target, bucket):
        for n in ast.walk(target):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                bucket.add(n.id)

    def _collect_named_exprs(node, bucket):
        if node is None:
            return
        for n in ast.walk(node):
            if isinstance(n, ast.NamedExpr) and isinstance(n.target, ast.Name):
                bucket.add(n.target.id)

    def _collect_pattern_names(pattern, bucket):
        for n in ast.walk(pattern):
            if isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name:
                bucket.add(n.name)
            elif isinstance(n, ast.MatchMapping) and n.rest:
                bucket.add(n.rest)

    def _collect_block_defs(nodes, bucket):
        for node in nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                bucket.add(node.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    bucket.add(alias.asname or alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if alias.name != "*":
                        bucket.add(alias.asname or alias.name)
            elif isinstance(node, ast.Assign):
                for t in node.targets:
                    _collect_target_names(t, bucket)
                _collect_named_exprs(node.value, bucket)
            elif isinstance(node, ast.AnnAssign):
                _collect_target_names(node.target, bucket)
                _collect_named_exprs(node.value, bucket)
            elif isinstance(node, ast.AugAssign):
                _collect_target_names(node.target, bucket)
                _collect_named_exprs(node.value, bucket)
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                _collect_target_names(node.target, bucket)
                _collect_named_exprs(node.iter, bucket)
                _collect_block_defs(node.body, bucket)
                _collect_block_defs(node.orelse, bucket)
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    _collect_named_exprs(item.context_expr, bucket)
                    if item.optional_vars is not None:
                        _collect_target_names(item.optional_vars, bucket)
                _collect_block_defs(node.body, bucket)
            elif isinstance(node, (ast.If, ast.While)):
                _collect_named_exprs(node.test, bucket)
                _collect_block_defs(node.body, bucket)
                _collect_block_defs(node.orelse, bucket)
            elif isinstance(node, ast.Try):
                _collect_block_defs(node.body, bucket)
                for h in node.handlers:
                    if h.name:
                        bucket.add(h.name)
                    _collect_block_defs(h.body, bucket)
                _collect_block_defs(node.orelse, bucket)
                _collect_block_defs(node.finalbody, bucket)
            elif isinstance(node, ast.Match):
                _collect_named_exprs(node.subject, bucket)
                for case in node.cases:
                    _collect_pattern_names(case.pattern, bucket)
                    _collect_named_exprs(case.guard, bucket)
                    _collect_block_defs(case.body, bucket)
            elif isinstance(node, ast.Global):
                bucket.update(node.names)
            elif isinstance(node, ast.Expr):
                _collect_named_exprs(node.value, bucket)

    _collect_block_defs(tree.body, mod_names)
    offenders = []

    def _collect_fn_locals(fn):
        local_defs = {
            a.arg for a in (fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs)
        }
        if fn.args.vararg:
            local_defs.add(fn.args.vararg.arg)
        if fn.args.kwarg:
            local_defs.add(fn.args.kwarg.arg)

        def _walk_locals(node):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    local_defs.add(child.name)
                    continue
                if isinstance(child, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp, ast.Lambda)):
                    # 海象运算符 := 在推导式中绑定到外层函数作用域
                    for sub in ast.walk(child):
                        if isinstance(sub, ast.NamedExpr) and isinstance(sub.target, ast.Name):
                            local_defs.add(sub.target.id)
                    continue
                if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
                    local_defs.add(child.id)
                elif isinstance(child, (ast.MatchAs, ast.MatchStar)) and child.name:
                    local_defs.add(child.name)
                elif isinstance(child, ast.MatchMapping) and child.rest:
                    local_defs.add(child.rest)
                elif isinstance(child, ast.ExceptHandler) and child.name:
                    local_defs.add(child.name)
                elif isinstance(child, ast.Import):
                    for alias in child.names:
                        local_defs.add(alias.asname or alias.name.split(".")[0])
                elif isinstance(child, ast.ImportFrom):
                    for alias in child.names:
                        if alias.name != "*":
                            local_defs.add(alias.asname or alias.name)
                _walk_locals(child)

        for stmt in fn.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                local_defs.add(stmt.name)
            elif isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    local_defs.add(alias.asname or alias.name.split(".")[0])
            elif isinstance(stmt, ast.ImportFrom):
                for alias in stmt.names:
                    if alias.name != "*":
                        local_defs.add(alias.asname or alias.name)
            else:
                _walk_locals(stmt)
                if isinstance(stmt, ast.Name) and isinstance(stmt.ctx, ast.Store):
                    local_defs.add(stmt.id)
        return local_defs

    def _visit_node(node, scope_avail, fn_name):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                _visit_node(dec, scope_avail, fn_name)
            for d in (node.args.defaults + [x for x in node.args.kw_defaults if x is not None]):
                _visit_node(d, scope_avail, fn_name)
            _check_fn(node, scope_avail)
            return
        if isinstance(node, ast.ClassDef):
            _check_class(node, scope_avail)
            return
        if isinstance(node, ast.Lambda):
            lam_args = {
                a.arg for a in (node.args.posonlyargs + node.args.args + node.args.kwonlyargs)
            }
            if node.args.vararg:
                lam_args.add(node.args.vararg.arg)
            if node.args.kwarg:
                lam_args.add(node.args.kwarg.arg)
            for d in (node.args.defaults + [x for x in node.args.kw_defaults if x is not None]):
                _visit_node(d, scope_avail, fn_name)
            _visit_node(node.body, scope_avail | lam_args, fn_name)
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            comp_scope = set(scope_avail)
            for gen in node.generators:
                _visit_node(gen.iter, comp_scope, fn_name)
                _collect_target_names(gen.target, comp_scope)
                for if_expr in gen.ifs:
                    _visit_node(if_expr, comp_scope, fn_name)
            if isinstance(node, ast.DictComp):
                _visit_node(node.key, comp_scope, fn_name)
                _visit_node(node.value, comp_scope, fn_name)
            else:
                _visit_node(node.elt, comp_scope, fn_name)
            return
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if node.id not in scope_avail:
                offenders.append((node.lineno, fn_name, node.id))
            return
        for child in ast.iter_child_nodes(node):
            _visit_node(child, scope_avail, fn_name)

    def _check_fn(fn, outer_names):
        avail = outer_names | _collect_fn_locals(fn)
        for stmt in fn.body:
            _visit_node(stmt, avail, fn.name)

    def _check_class(cls, outer_names):
        for dec in cls.decorator_list:
            _visit_node(dec, outer_names, cls.name)
        for base in cls.bases:
            _visit_node(base, outer_names, cls.name)
        for kw in cls.keywords:
            _visit_node(kw.value, outer_names, cls.name)
        cls_names = set()
        _collect_block_defs(cls.body, cls_names)
        for item in cls.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                # 类体装饰器（如 @prop.setter）可见类内属性，但方法体仍按外层作用域解析
                for dec in item.decorator_list:
                    _visit_node(dec, outer_names | cls_names, cls.name)
                for d in (item.args.defaults + [x for x in item.args.kw_defaults if x is not None]):
                    _visit_node(d, outer_names | cls_names, cls.name)
                _check_fn(item, outer_names)
            elif isinstance(item, ast.ClassDef):
                _check_class(item, outer_names)

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                _visit_node(dec, mod_names, node.name)
            for d in (node.args.defaults + [x for x in node.args.kw_defaults if x is not None]):
                _visit_node(d, mod_names, node.name)
            _check_fn(node, mod_names)
        elif isinstance(node, ast.ClassDef):
            _check_class(node, mod_names)
    return offenders


class DevContractsGuardTest(unittest.TestCase):
    def test_zero_framework_and_stdlib_import_boundary(self):
        """契约 2.1：app/ 与 scripts/ninfer/ 仅允许标准库、仓内模块与批准列表内依赖。"""
        local_mods = _local_module_names()
        offenders = {}
        for folder in ("app", "scripts/ninfer"):
            for py_path in sorted((ROOT / folder).glob("*.py")):
                rel = py_path.relative_to(ROOT).as_posix()
                bad = find_disallowed_imports(py_path.read_text(encoding="utf-8"), rel, local_mods=local_mods)
                if bad:
                    offenders[rel] = bad
        self.assertEqual(
            offenders,
            {},
            msg=(
                f"发现未批准的第三方 Python 导入：{offenders}。\n"
                "修复建议：请改用 Python 标准库（如 urllib.request / http.client / json）；"
                "如确需新增依赖须先经确认并同步更新 requirements.txt、app/updater.py 与 docs/dev-contracts.md 第 2.1 节。"
            ),
        )

    def test_requirements_minimal_and_pinned(self):
        """契约 2.1：requirements.txt 必须保持最小依赖集且全部使用 == 精确锁定版本。"""
        lines = [
            ln.strip()
            for ln in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        found_pkgs = set()
        unpinned = []
        for ln in lines:
            if "==" not in ln:
                unpinned.append(ln)
                continue
            pkg = ln.split("==", 1)[0].strip().lower()
            found_pkgs.add(pkg)
        self.assertEqual(
            unpinned,
            [],
            msg=(
                f"requirements.txt 存在未用 == 精确锁版本的条目：{unpinned}。\n"
                "修复建议：所有依赖必须精确锁版本（pkg==x.y.z），详见 docs/dev-contracts.md 第 2.1 节。"
            ),
        )
        self.assertEqual(
            found_pkgs,
            APPROVED_REQUIREMENTS,
            msg=(
                f"requirements.txt 包集合与契约批准白名单不一致：当前={sorted(found_pkgs)}，"
                f"白名单={sorted(APPROVED_REQUIREMENTS)}。\n"
                "修复建议：未经明确批准禁止新增第三方依赖；如已获批准，请同步更新本守卫与 docs/dev-contracts.md 第 2.1 节。"
            ),
        )

    def test_no_rclone_install_or_execution_in_remote_colab_scripts(self):
        """契约 6.1：严禁在 Colab 容器远端脚本中安装或运行 rclone。"""
        offenders = {}
        for rel in REMOTE_COLAB_SCRIPTS:
            path = ROOT / rel
            self.assertTrue(path.is_file(), f"缺少远端脚本：{rel}")
            hits = find_remote_rclone_violations(path.read_text(encoding="utf-8"))
            if hits:
                offenders[rel] = hits
        self.assertEqual(
            offenders,
            {},
            msg=(
                f"远端 Colab 脚本出现禁止的 rclone 安装或运行语句：{offenders}。\n"
                "修复建议：Colab 容器内必须使用 prepare_drive_token.py + restore_cache.py 原生 Drive API v3，"
                "详见 docs/dev-contracts.md 第 6.1 节。"
            ),
        )

    def test_runtime_entrypoints_respect_colab_private_dir(self):
        """契约 3.2：核心运行时入口必须读取 COLAB_PRIVATE_DIR，禁止写死 ./private。"""
        missing = []
        for rel in PRIVATE_DIR_AWARE_FILES:
            text = (ROOT / rel).read_text(encoding="utf-8")
            if "COLAB_PRIVATE_DIR" not in text:
                missing.append(rel)
        self.assertEqual(
            missing,
            [],
            msg=(
                f"以下运行时入口未支持 COLAB_PRIVATE_DIR 隔离目录：{missing}。\n"
                "修复建议：统一优先读取环境变量 COLAB_PRIVATE_DIR，未设置时再回退 <ROOT>/private，"
                "详见 docs/dev-contracts.md 第 3.2 节。"
            ),
        )

    def test_external_binaries_pinned_with_sha256(self):
        """契约 2.2：Dockerfile 中的 rclone 与远端脚本中的 frpc 必须锁定版本并校验 SHA-256。"""
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertRegex(
            dockerfile,
            r"ARG\s+RCLONE_VERSION=\d+\.\d+\.\d+",
            msg="Dockerfile 缺少精确锁定的 RCLONE_VERSION（见 docs/dev-contracts.md 第 2.2 节）。",
        )
        self.assertIn(
            "sha256sum -c -",
            dockerfile,
            msg="Dockerfile 下载 rclone 缺少 sha256sum -c - 完整性校验（见 docs/dev-contracts.md 第 2.2 节）。",
        )

        remote_sh = (ROOT / "scripts" / "ninfer" / "deploy-unified-remote.sh").read_text(encoding="utf-8")
        self.assertRegex(
            remote_sh,
            r"FRP_VER=\"\$\{FRP_VERSION:-[0-9]+\.[0-9]+\.[0-9]+\}\"",
            msg="deploy-unified-remote.sh 缺少默认锁定的 FRP_VER 版本号（见 docs/dev-contracts.md 第 2.2 节）。",
        )
        self.assertRegex(
            remote_sh,
            r"FRP_SHA=\"\$\{FRP_SHA256:-[0-9a-f]{64}\}\"",
            msg="deploy-unified-remote.sh 缺少默认锁定的 64 位 FRP_SHA256（见 docs/dev-contracts.md 第 2.2 节）。",
        )
        self.assertIn(
            "sha256sum -c -",
            remote_sh,
            msg="deploy-unified-remote.sh 安装 frpc 缺少 sha256sum -c - 完整性校验（见 docs/dev-contracts.md 第 2.2 节）。",
        )

        # llama-server 只允许本地自检、Drive 缓存和本机源码编译，禁止动态下载未经校验的二进制。
        installer = remote_sh.split("install_llama_server() {", 1)[1].split("install_sd_server() {", 1)[0]
        self.assertNotRegex(remote_sh, r"github\.com/(?:repos/)?ggml-org/llama\.cpp/releases")
        self.assertNotRegex(installer, r"\b(?:curl|wget)\s|urlopen\(")
        self.assertIn("--target llama-server", installer)

    def test_web_index_has_zero_external_cdn_assets(self):
        """契约 2.1：web/index.html、web/login.html 与 web/maintenance.html 必须保持单文件零外部 CDN JS/CSS 依赖。"""
        for rel in ("web/index.html", "web/login.html", "web/maintenance.html"):
            html = (ROOT / rel).read_text(encoding="utf-8")
            hits = find_external_web_assets(html)
            self.assertEqual(
                hits,
                [],
                msg=(
                    f"{rel} 检测到外部 http(s) 或 // 脚本/样式引用：{hits}。\n"
                    "修复建议：本项目前端坚持零构建链、零外链单文件原则，请移除外部 CDN 引用，"
                    "详见 docs/dev-contracts.md 第 2.1 节。"
                ),
            )

    def test_app_version_matches_latest_changelog_entry(self):
        """契约 9.2：app/server.py 的 APP_VERSION 必须与 CHANGELOG.md 顶部版本号同步。"""
        server_py = (ROOT / "app" / "server.py").read_text(encoding="utf-8")
        m_ver = re.search(r'^APP_VERSION\s*=\s*"([^"]+)"', server_py, re.M)
        self.assertIsNotNone(m_ver, "未在 app/server.py 中找到 APP_VERSION 定义。")
        app_ver = m_ver.group(1)

        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        m_cl = re.search(r"^##\s+\[([^\]]+)\]", changelog, re.M)
        self.assertIsNotNone(m_cl, "未在 CHANGELOG.md 中找到首个 ## [x.y.z] 版本标题。")
        changelog_ver = m_cl.group(1)

        self.assertEqual(
            app_ver,
            changelog_ver,
            msg=(
                f"版本号不一致：app/server.py APP_VERSION={app_ver!r}，CHANGELOG.md 顶部={changelog_ver!r}。\n"
                "修复建议：发版或升版时必须同步修改 app/server.py、web/index.html 与 CHANGELOG.md，详见 docs/dev-contracts.md 第 9.2 节。"
            ),
        )
        # 同步校验 web/index.html 三处版本号（App.version、顶栏胶囊、移动端入口），防止热更新后误报缓存旧版
        html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
        m_js_ver = re.search(r'\bversion:\s*"(\d+\.\d+\.\d+)"', html)
        self.assertIsNotNone(m_js_ver, "未在 web/index.html 中找到 App.version 定义。")
        self.assertEqual(
            m_js_ver.group(1),
            app_ver,
            msg=(
                f"版本号不一致：web/index.html App.version={m_js_ver.group(1)!r}，app/server.py APP_VERSION={app_ver!r}。\n"
                "修复建议：同步修改 web/index.html 的 App.version，避免所有用户升级后触发缓存旧版告警。"
            ),
        )
        self.assertIn(f'id="btnVersionUpdate" title="查看当前版本、检查更新或一键在线热更新">v{app_ver}</button>', html)
        self.assertIn(f'id="iosMobVersionVal">v{app_ver} ›</span>', html)
        login_html = (ROOT / "web" / "login.html").read_text(encoding="utf-8")
        self.assertIn(
            f'<span class="ver-pill">v{app_ver}</span>',
            login_html,
            msg=(
                f"版本号不一致：web/login.html 未包含 v{app_ver}。\n"
                "修复建议：同步修改 web/login.html 顶部的 ver-pill 版本号。"
            ),
        )

    def test_no_secrets_or_personal_paths_in_production_files(self):
        """契约 7.2：生产代码、前端、脚本、容器配置与文档严禁硬编码个人绝对路径或真实密钥。"""
        scan_files = [
            *(ROOT / "app").glob("*.py"),
            ROOT / "web" / "index.html",
            ROOT / "web" / "login.html",
            ROOT / "web" / "maintenance.html",
            ROOT / "colab.sh",
            ROOT / "scripts" / "dev-local.sh",
            ROOT / "scripts" / "deploy-update.sh",
            ROOT / "scripts" / "check.sh",
            *(ROOT / "scripts" / "ninfer").glob("*.py"),
            *(ROOT / "scripts" / "ninfer").glob("*.sh"),
            ROOT / "Dockerfile",
            ROOT / "docker-compose.yml",
            ROOT / "docker-compose.dev.yml",
            ROOT / ".github" / "workflows" / "ci.yml",
            ROOT / "AGENTS.md",
            ROOT / "README.md",
            ROOT / "CHANGELOG.md",
            ROOT / "CONTRIBUTING.md",
            ROOT / "SECURITY.md",
            *(ROOT / "docs").glob("*.md"),
        ]
        offenders = {}
        for path in scan_files:
            hits = find_secret_or_local_path_leaks(path.read_text(encoding="utf-8"))
            if hits:
                offenders[path.relative_to(ROOT).as_posix()] = hits
        self.assertEqual(
            offenders,
            {},
            msg=(
                f"检测到疑似个人绝对路径或真实令牌泄露：{offenders}。\n"
                "修复建议：立即脱敏并改用相对路径或环境变量占位符，详见 docs/dev-contracts.md 第 7.2 节。"
            ),
        )

    def test_contract_docs_links_and_instruction_budget(self):
        """契约 1：AGENTS.md 保持精简指令预算（<=150 行）且全部契约文档相对链接与锚点有效。"""
        agents_path = ROOT / "AGENTS.md"
        agents_lines = agents_path.read_text(encoding="utf-8").splitlines()
        self.assertLessEqual(
            len(agents_lines),
            AGENTS_MAX_LINES,
            msg=(
                f"AGENTS.md 当前 {len(agents_lines)} 行，超过指令预算上限 {AGENTS_MAX_LINES} 行。\n"
                "修复建议：将细节规则下沉至 docs/dev-contracts.md，保持根目录 AGENTS.md 为精简速查地图。"
            ),
        )

        for rel in ("AGENTS.md", "docs/dev-contracts.md", "CONTRIBUTING.md"):
            doc = ROOT / rel
            broken = find_broken_doc_links(doc)
            self.assertEqual(
                broken,
                [],
                msg=(
                    f"{rel} 存在失效的相对链接或断锚点：{broken}。\n"
                    "修复建议：修正链接路径/锚点或移除已删除文件引用。"
                ),
            )

    def test_no_undefined_names_in_python_sources(self):
        """契约守卫：app/*.py 与 scripts/ninfer/*.py 全部函数与方法体不得存在未定义变量引用（杜绝运行时 NameError）。"""
        offenders = []
        for pattern in ("app/*.py", "scripts/ninfer/*.py"):
            for path in sorted(ROOT.glob(pattern)):
                rel = path.relative_to(ROOT).as_posix()
                hits = find_undefined_names_in_python(path.read_text(encoding="utf-8"), filename=rel)
                for lineno, fn_name, sym in hits:
                    offenders.append(f"{rel}:{lineno} ({fn_name}) -> {sym}")
        self.assertEqual(
            offenders,
            [],
            msg=(
                f"检测到未定义变量/函数引用（将触发运行时 NameError）：{offenders}。\n"
                "修复建议：核对形参名或目标函数名并补齐对应单测。"
            ),
        )

    def test_python_sources_have_no_undefined_names(self):
        """契约 10：app/*.py 与 scripts/ninfer/*.py 全作用域 symtable 校验（精确拦截推导式/lambda/嵌套闭包 NameError）。"""
        offenders = {}
        for folder in (ROOT / "app", ROOT / "scripts" / "ninfer"):
            for path in sorted(folder.glob("*.py")):
                rel = path.relative_to(ROOT).as_posix()
                hits = find_undefined_names(path.read_text(encoding="utf-8"), rel)
                if hits:
                    offenders[rel] = hits
        self.assertEqual(
            offenders,
            {},
            msg=(
                f"检测到未定义变量引用（运行期触发 NameError）：{offenders}。\n"
                "修复建议：修正变量/函数名拼写或补齐作用域绑定。"
            ),
        )


class ContractGuardSelfTest(unittest.TestCase):
    """反例自检：验证各项契约守卫在面对真实违规样本时确实能够报错拦截，杜绝空壳守卫。"""

    def test_negative_examples_are_caught_by_guards(self):
        # 1. 反例：在纯标准库模块里引入 requests / fastapi
        self.assertEqual(
            find_disallowed_imports("import json\nimport requests\nfrom fastapi import FastAPI\n", "app/gateway.py"),
            ["fastapi", "requests"],
        )

        # 2. 反例：远端脚本中多种安装/运行 rclone 写法（注释与 rm 清理不误报）
        self.assertEqual(find_remote_rclone_violations("# 严禁安装 rclone\nrm -f /content/.rclone.conf\n"), [])
        self.assertTrue(find_remote_rclone_violations("apt-get install -y \\\n  rclone\n"))
        self.assertTrue(find_remote_rclone_violations("RCLONE_CONFIG=/tmp/r.conf rclone copy gdrive:a /tmp/a\n"))
        self.assertTrue(find_remote_rclone_violations("sudo /usr/bin/rclone sync gdrive:a /tmp/a\n"))
        self.assertTrue(find_remote_rclone_violations('subprocess.run(["rclone", "copy", "a", "b"])\n'))

        # 3. 反例：跨行外链脚本、协议相对链接与 CSS @import
        self.assertTrue(find_external_web_assets('<script\n  src="https://cdn.example.com/vue.js"></script>\n'))
        self.assertTrue(find_external_web_assets('<script src="//cdn.example.com/app.js"></script>\n'))
        self.assertTrue(find_external_web_assets('<style>@import url("https://fonts.example.com/a.css");</style>\n'))

        # 4. 反例：动态拼装路径与令牌（避免源码自身字面量触发全仓隐私扫描）
        sample_leak = (
            "DATA = '" + "/" + "Users/alice/secret'\n"
            "TOK = '" + "hf_" + "AbCdEfGhIjKlMnOpQrStUvWxYz'\n"
        )
        self.assertEqual(len(find_secret_or_local_path_leaks(sample_leak)), 2)

        # 5. 反例：断文件链接、断锚点被拦；代码围栏与可选标题不误报
        self.assertEqual(
            find_broken_doc_links(
                ROOT / "AGENTS.md",
                text=(
                    "参见 [不存在](docs/no-such-file.md)\n"
                    "参见 [断锚点](docs/dev-contracts.md#does-not-exist)\n"
                    '有效带标题 [ok](docs/dev-contracts.md "开发契约")\n'
                    "```md\n[围栏示例](not-a-real-file.md)\n```\n"
                ),
            ),
            ["docs/no-such-file.md", "docs/dev-contracts.md#does-not-exist"],
        )

        # 6. 反例：未定义变量/函数（复现 v6.9.0 session_name 与 parse_meta 故障）必被 AST 与 symtable 双守卫拦截，合法属性 setter/闭包/global 不误报
        bad_py = (
            "def parse_keepalive_info(active_sess):\n"
            "    return sync_fn(session_name)\n"
            "def _resolve_round():\n"
            "    return parse_meta()\n"
            "def sync_fn(x):\n"
            "    return [i for i in range(3) if x]\n"
            "class Demo:\n"
            "    @property\n"
            "    def val(self):\n"
            "        return 1\n"
            "    @val.setter\n"
            "    def val(self, v):\n"
            "        self._v = v\n"
        )
        self.assertEqual(
            find_undefined_names_in_python(bad_py, "bad_sample.py"),
            [(2, "parse_keepalive_info", "session_name"), (4, "_resolve_round", "parse_meta")],
        )
        self.assertEqual(
            find_undefined_names("def f(active_sess):\n    return session_name\n", "sample.py"),
            [(1, "f", "session_name")],
        )
        self.assertTrue(find_undefined_names("def f(items):\n    a = [x for x in items]\n    return x\n", "sample.py"))
        self.assertTrue(find_undefined_names("def f():\n    g = lambda sess: sess\n    return sess\n", "sample.py"))
        self.assertTrue(find_undefined_names("def f():\n    if True:\n        def inner(sess): return sess\n    return sess\n", "sample.py"))
        self.assertEqual(find_undefined_names("def a():\n    global _G\n    _G = 1\ndef b():\n    return _G\n", "sample.py"), [])


if __name__ == "__main__":
    unittest.main()
