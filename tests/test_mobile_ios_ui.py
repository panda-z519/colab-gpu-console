"""移动端 iOS 风格重设计（OpenSpec redesign-ios-mobile-ui）L1 + L2 契约单测。

覆盖 OpenSpec 验收场景 S1–S20 的离线自动化门禁：
- L1：零嵌套 @media、--ios-* 浅/深双主题成对定义闭环、WCAG 2.1 对比度实算（含反例自检）、
      零外链 CDN、viewport-fit=cover 与桌面端 >768px 新增节点静态隐藏守卫。
- L2：Node vm 离线沙盒真执行 4-Tab 状态机、关弹窗不回弹、滚动收敛滞回与 390<->1440 视口还原、
      跨分舱跳转联动、窄屏实时活动条夹紧以及多层 Escape 按 z-index 严格逐层关闭。
"""

import json
import pathlib
import re
import subprocess
import unittest

from tests import test_dev_contracts

ROOT = pathlib.Path(__file__).resolve().parent.parent
HTML_PATH = ROOT / "web" / "index.html"

MOBILE_ONLY_NEW_IDS = (
    "iosNavInlineTitle",
    "iosMobHeadMachines",
    "iosMobHeadLogs",
    "iosMobHeadGateway",
    "iosMobHeadAccount",
    "iosMobGatewayHero",
    "iosMobAccountPrefs",
)


def extract_first_style_css(html_text):
    m = re.search(r"<style>(.*?)</style>", html_text, re.S)
    if not m:
        raise AssertionError("未找到首个无属性 <style> 标签")
    return m.group(1)


def find_nested_media_and_brace_imbalance(css_text):
    """移除注释后逐行校验零嵌套 @media 与大括号平衡（与 test_console_server 同口径且更严格）。"""
    no_comments = re.sub(r"/\*[\s\S]*?\*/", "", css_text)
    brace_depth = 0
    nested = []
    for lineno, line in enumerate(no_comments.splitlines(), 1):
        if "@media" in line and brace_depth > 0:
            nested.append((lineno, line.strip()))
        brace_depth += line.count("{") - line.count("}")
    return nested, brace_depth


def extract_ios_theme_tokens(css_text):
    """提取末尾 @media (max-width: 768px) { ... } 主块内浅色与深色块的全部 --ios-* 变量。"""
    no_comments = re.sub(r"/\*[\s\S]*?\*/", "", css_text)
    marker = "@media (max-width: 768px) {"
    idx = no_comments.rfind(marker)
    if idx < 0:
        return {}, {}
    sub = no_comments[idx:]
    light_m = re.search(r":root\s*,\s*\[data-theme=\"light\"\]\s*\{([^}]*)\}", sub, re.S)
    dark_m = re.search(r"\[data-theme=\"dark\"\]\s*\{([^}]*)\}", sub, re.S)
    parse_vars = lambda block: dict(re.findall(r"(--ios-[\w-]+)\s*:\s*([^;]+);", block or ""))
    return parse_vars(light_m.group(1) if light_m else ""), parse_vars(dark_m.group(1) if dark_m else "")


def parse_css_color(color_str):
    s = color_str.strip().lower()
    if s.startswith("#"):
        h = s[1:]
        if len(h) == 3:
            h = "".join(ch * 2 for ch in h)
        return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), 1.0)
    m = re.match(r"rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)(?:\s*,\s*([\d.]+))?\s*\)", s)
    if not m:
        raise ValueError(f"不支持的颜色格式: {color_str}")
    return (float(m.group(1)), float(m.group(2)), float(m.group(3)), float(m.group(4)) if m.group(4) is not None else 1.0)


def blend_rgba(fg_rgba, bg_rgb):
    a = fg_rgba[3]
    return (
        a * fg_rgba[0] + (1.0 - a) * bg_rgb[0],
        a * fg_rgba[1] + (1.0 - a) * bg_rgb[1],
        a * fg_rgba[2] + (1.0 - a) * bg_rgb[2],
        1.0,
    )


def relative_luminance(rgb):
    channels = []
    for v in rgb[:3]:
        c = v / 255.0
        channels.append(c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4)
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]


def contrast_ratio(fg_str, bg_str, base_str=None):
    bg = parse_css_color(bg_str)
    if base_str is not None:
        bg = blend_rgba(bg, parse_css_color(base_str))
    fg = blend_rgba(parse_css_color(fg_str), bg)
    l1, l2 = sorted((relative_luminance(fg), relative_luminance(bg)), reverse=True)
    return (l1 + 0.05) / (l2 + 0.05)


class MobileIosUiStaticContractsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = HTML_PATH.read_text(encoding="utf-8")
        cls.css = extract_first_style_css(cls.html)

    def test_l1_zero_nested_media_and_balanced_braces_with_negative_example(self):
        """S3/S19：零嵌套 @media、大括号平衡，且反例能拦截真实嵌套。"""
        nested, depth = find_nested_media_and_brace_imbalance(self.css)
        self.assertEqual(nested, [], f"检测到 CSS 嵌套 @media：{nested}")
        self.assertEqual(depth, 0, f"CSS 大括号不平衡：depth={depth}")

        # 反例自检：确认守卫并非空壳
        bad_css = "@media (max-width: 768px) {\n  @media (prefers-color-scheme: dark) { body { color: #fff; } }\n}\n"
        bad_nested, _ = find_nested_media_and_brace_imbalance(bad_css)
        self.assertTrue(len(bad_nested) >= 1, "反例自检失败：未拦截嵌套 @media")

    def test_l1_mobile_layout_refinements_live_in_final_768_block(self):
        """确认手机端指挥条单行主次、设置 5-Tab 横滑不裁切、筛选全宽与观测台卡片/空态对齐规则均位于末尾 768px 块内。"""
        no_comments = re.sub(r"/\*[\s\S]*?\*/", "", self.css)
        marker = "@media (max-width: 768px) {"
        idx = no_comments.rfind(marker)
        self.assertGreater(idx, 0)
        final_block = no_comments[idx:]
        for selector in (
            ".cmd-actions",
            "#cmdPrimaryRow .cmd-more-wrap",
            "#settingsModal .modal-tabs",
            ".tuw-filter-left .tuw-select",
            ".tuw-status-pills",
            ".tuw-table td > .tuw-td-val",
            ".tuw-table td[colspan]",
        ):
            self.assertIn(selector, final_block, f"末尾 768px 块缺少移动端排版修复选择器：{selector}")
        self.assertIn('<div class="tuw-td-val">', self.html)
        # 强属性断言（防止被桌面 190px 钳制、Flex 压缩裁切、旧 Safari 缺 100vh 回退）
        self.assertRegex(final_block, r"#cmdPrimaryRow\s*>\s*\.btn\s*\{[^}]*flex\s*:\s*1\s+1\s+190px", "#cmdPrimaryRow > .btn 移动端基础宽度需 ≥190px 防止双主按钮（如追加开抢）在 375~390px 窄屏同排挤压裁切")
        self.assertRegex(final_block, r"#tuwLogSort\s*\{[^}]*max-width\s*:\s*none", "#tuwLogSort 必须覆盖 .tuw-select max-width: 190px")
        self.assertRegex(final_block, r"\.tuw-filter-left\s+\.tuw-select\s*\{[^}]*max-width\s*:\s*none", ".tuw-filter-left .tuw-select 必须覆盖 max-width: 190px")
        self.assertRegex(final_block, r"#settingsModal\s+\.modal-tabs\s*\{[^}]*flex-shrink\s*:\s*0", "#settingsModal .modal-tabs 必须设置 flex-shrink: 0 防止激活边框被压缩裁切")
        self.assertRegex(final_block, r"\.top-more-menu\s*\{[^}]*100vh[^}]*100dvh", ".top-more-menu 需同时提供 100vh 回退与 100dvh")
        self.assertRegex(final_block, r"\.tuw-table\s+td\[colspan\]::before\s*\{[^}]*display\s*:\s*none", "空态行 td[colspan] 必须隐藏 ::before 避免右偏")
        # 顶栏菜单与灵动岛/抽屉/指挥条更多菜单互斥防层级倒挂
        self.assertRegex(self.html, r"function\s+openStatusOrb\s*\(\)\s*\{\s*closeTopMoreMenu\(\);")
        self.assertRegex(self.html, r"function\s+openConfigDrawer\s*\([^)]*\)\s*\{\s*closeTopMoreMenu\(\);")

    def test_l1_ios_tokens_paired_light_dark_and_all_vars_defined(self):
        """S3/S19：所有 --ios-* 在浅/深块成对定义，且全文 var(--*) 零未定义引用。"""
        light_vars, dark_vars = extract_ios_theme_tokens(self.css)
        self.assertGreaterEqual(len(light_vars), 20, "浅色 --ios-* 语义令牌数量不足")
        self.assertEqual(
            set(light_vars.keys()),
            set(dark_vars.keys()),
            f"浅/深色 --ios-* 令牌不对称：差集={set(light_vars) ^ set(dark_vars)}",
        )

        # 全文 var(--*) 定义闭环
        defined = set(re.findall(r"(--[\w-]+)\s*:", self.css))
        used = set(re.findall(r"var\(\s*(--[\w-]+)", self.html))
        undefined = sorted(u for u in used if u not in defined)
        self.assertEqual(undefined, [], f"存在未定义 CSS 变量：{undefined}")

        # 反例自检：深色漏定义 1 个 --ios-* 必须被发现
        bad_pair = dict(dark_vars)
        bad_pair.pop("--ios-bg")
        self.assertNotEqual(set(light_vars.keys()), set(bad_pair.keys()))

    def test_l1_wcag_contrast_ratios_light_and_dark_with_negative_example(self):
        """S3/S19：解析 web/index.html 实际 --ios-* 色值，断言浅/深色全量文字对比度 >= 4.5:1。"""
        light, dark = extract_ios_theme_tokens(self.css)
        checks = [
            ("Light label/cell", light["--ios-label"], light["--ios-cell"], None),
            ("Light label-2/cell", light["--ios-label-2"], light["--ios-cell"], None),
            ("Light label-2/bg", light["--ios-label-2"], light["--ios-bg"], None),
            ("Light white/accent-fill", "#ffffff", light["--ios-accent-fill"], None),
            ("Light white/red-fill", "#ffffff", light["--ios-red-fill"], None),
            ("Light accent-text/tint", light["--ios-accent-text"], light["--ios-accent-tint"], light["--ios-cell"]),
            ("Light green-text/tint", light["--ios-green-text"], light["--ios-green-tint"], light["--ios-cell"]),
            ("Light orange-text/tint", light["--ios-orange-text"], light["--ios-orange-tint"], light["--ios-cell"]),
            ("Light red-text/tint", light["--ios-red-text"], light["--ios-red-tint"], light["--ios-cell"]),
            ("Light accent-text/tint on bg", light["--ios-accent-text"], light["--ios-accent-tint"], light["--ios-bg"]),
            ("Light green-text/tint on bg", light["--ios-green-text"], light["--ios-green-tint"], light["--ios-bg"]),
            ("Light orange-text/tint on bg", light["--ios-orange-text"], light["--ios-orange-tint"], light["--ios-bg"]),
            ("Light red-text/tint on bg", light["--ios-red-text"], light["--ios-red-tint"], light["--ios-bg"]),
            ("Light label-2/fill-2 on bg", light["--ios-label-2"], light["--ios-fill-2"], light["--ios-bg"]),
            ("Dark label/cell", dark["--ios-label"], dark["--ios-cell"], None),
            ("Dark label-2/tile", dark["--ios-label-2"], dark["--ios-tile-bg"], None),
            ("Dark label-2/cell", dark["--ios-label-2"], dark["--ios-cell"], None),
            ("Dark label-2/bg", dark["--ios-label-2"], dark["--ios-bg"], None),
            ("Dark white/accent-fill", "#ffffff", dark["--ios-accent-fill"], None),
            ("Dark white/red-fill", "#ffffff", dark["--ios-red-fill"], None),
            ("Dark accent-text/tint", dark["--ios-accent-text"], dark["--ios-accent-tint"], dark["--ios-cell"]),
            ("Dark green-text/tint", dark["--ios-green-text"], dark["--ios-green-tint"], dark["--ios-cell"]),
            ("Dark orange-text/tint", dark["--ios-orange-text"], dark["--ios-orange-tint"], dark["--ios-cell"]),
            ("Dark red-text/tint", dark["--ios-red-text"], dark["--ios-red-tint"], dark["--ios-cell"]),
        ]
        for label, fg, bg, base in checks:
            r = contrast_ratio(fg, bg, base)
            self.assertGreaterEqual(r, 4.5, f"对比度不达标：{label} 仅 {r:.2f}:1 (< 4.5:1)")

        # 反例自检：低对比度浅灰字必须小于 4.5
        self.assertLess(contrast_ratio("#999999", "#ffffff"), 4.5)

    def test_l1_mobile_prefs_include_token_usage_and_timing_history_entries(self):
        """手机端账号与设置分组必须提供 AI 用量观测台与抢占耗时历史直达入口，且空态按钮组居中对齐。"""
        self.assertIn('id="btnIosPrefTokenUsage"', self.html)
        self.assertIn('id="btnIosPrefTimingHistory"', self.html)
        self.assertIn("btnIosPrefTokenUsage", self.html)
        self.assertIn("openTokenUsageWorkbench", self.html)
        self.assertIn("btnIosPrefTimingHistory", self.html)
        self.assertIn("openTimingHistoryModal", self.html)
        m_empty = re.search(r"\.tuw-empty-actions\s*\{([^}]*)\}", self.css)
        self.assertIsNotNone(m_empty)
        self.assertIn("justify-content: center", m_empty.group(1))

    def test_l1_desktop_zero_pollution_and_accessibility_anchors(self):
        """S1/S4/S6/S11/S19：桌面端新增节点默认隐藏、viewport-fit=cover、降透明回退、零外链、脚本数 >= 2。"""
        self.assertIn("viewport-fit=cover", self.html)
        self.assertIn("@media (max-width: 768px) and (prefers-reduced-transparency: reduce)", self.css)
        self.assertRegex(self.css, r"\.ios-mob-only\s*\{\s*display\s*:\s*none\s*;\s*\}")
        self.assertEqual(self.html.count('id="mobileBottomNav"'), 1)
        self.assertEqual(test_dev_contracts.find_external_web_assets(self.html), [])

        scripts = re.findall(r"<script[^>]*>([\s\S]*?)</script>", self.html)
        self.assertGreaterEqual(len(scripts), 2)

        # 所有移动端专属新增节点必须带 ios-mob-only 类，保证 >768px 桌面端完全不可见
        for dom_id in MOBILE_ONLY_NEW_IDS:
            m = re.search(rf"<[^>]*class=\"[^\"]*ios-mob-only[^\"]*\"[^>]*id=\"{dom_id}\"", self.html)
            self.assertIsNotNone(m, f"移动端专属节点 #{dom_id} 缺少 .ios-mob-only 默认隐藏类")

        # 手机端版本检查入口与本地测试版角标均具备可见锚点
        self.assertIn('id="btnIosPrefUpdate"', self.html)
        self.assertIn('id="iosMobVersionVal"', self.html)
        self.assertIn(".dev-test-pill.is-dev-mode", self.css)

    def test_l1_mobile_version_sync_and_narrow_hit_target_no_overlap(self):
        """OCR 守卫：#iosMobVersionVal 静态版本号与顶栏一致，且 <=380px 顶栏按钮伪元素热区零重叠。"""
        top_ver_m = re.search(r'id="btnVersionUpdate"[^>]*>(v[\d.]+)<', self.html)
        mob_ver_m = re.search(r'id="iosMobVersionVal"[^>]*>(v[\d.]+)\s*›<', self.html)
        self.assertIsNotNone(top_ver_m, "未找到 #btnVersionUpdate 版本号")
        self.assertIsNotNone(mob_ver_m, "未找到 #iosMobVersionVal 版本号")
        self.assertEqual(
            mob_ver_m.group(1),
            top_ver_m.group(1),
            f"#iosMobVersionVal ({mob_ver_m.group(1)}) 与 #btnVersionUpdate ({top_ver_m.group(1)}) 版本号不同步",
        )

        # 解析最后一个 @media (max-width: 380px) 块，校验热区水平外扩之和 <= .top-controls gap
        no_comments = re.sub(r"/\*[\s\S]*?\*/", "", self.css)
        marker = "@media (max-width: 380px) {"
        idx = no_comments.rfind(marker)
        self.assertGreater(idx, 0, "未找到 @media (max-width: 380px) 块")
        block_380 = no_comments[idx:]
        gap_m = re.search(r"\.top-controls\s*\{[^}]*gap\s*:\s*(\d+(?:\.\d+)?)px", block_380, re.S)
        self.assertIsNotNone(gap_m, "未在 <=380px 块内找到 .top-controls gap")
        gap_px = float(gap_m.group(1))

        after_m = re.search(
            r"#btnMobileAddMachine::after\s*,\s*#btnTopMore::after\s*,\s*#mobTopBalancePill::after\s*\{[^}]*inset\s*:\s*([^;]+);",
            block_380,
            re.S,
        )
        self.assertIsNotNone(after_m, "<=380px 块内缺少顶栏按钮 ::after 水平热区收窄覆盖，会与 5px gap 重叠")
        parts = [float(p.replace("px", "")) for p in after_m.group(1).split()]
        horiz_inset = parts[1] if len(parts) >= 2 else parts[0]
        horiz_expand = max(0.0, -horiz_inset)
        self.assertLessEqual(
            horiz_expand * 2,
            gap_px,
            f"<=380px 顶栏按钮热区重叠：两侧外扩合计 {horiz_expand * 2}px > gap {gap_px}px",
        )
        # 反例自检：若仍沿用 -4px 外扩与 5px gap，必然重叠
        self.assertGreater(4.0 * 2, gap_px)

    def test_l1_topbar_split_screen_menu_close_and_cmd_top_responsive_guards(self):
        """复审反回归守卫：769~1080px 分屏 Star 不双杀、openModal 统一收菜单、<=1040px 指挥条去竖线。"""
        no_comments = re.sub(r"/\*[\s\S]*?\*/", "", self.css)
        # 1) 769~1080px 隐藏顶栏 #githubStarSplit 时必须同步释放菜单内 .compact-menu-inline / .compact-menu-block
        split_m = re.search(
            r"@media\s*\(min-width:\s*769px\)\s*and\s*\(max-width:\s*1080px\)\s*\{([\s\S]*?)\n\}",
            no_comments,
        )
        self.assertIsNotNone(split_m, "缺少 @media (min-width: 769px) and (max-width: 1080px) 分屏衔接块")
        split_body = split_m.group(1)
        self.assertIn("#githubStarSplit", split_body)
        self.assertIn(".compact-menu-inline", split_body)
        self.assertIn(".compact-menu-block", split_body)

        # 2) 769~880px 极限分屏必须收敛顶栏图标按钮文字避免溢出
        narrow_m = re.search(
            r"@media\s*\(min-width:\s*769px\)\s*and\s*\(max-width:\s*880px\)\s*\{([\s\S]*?)\n\}",
            no_comments,
        )
        self.assertIsNotNone(narrow_m, "缺少 @media (min-width: 769px) and (max-width: 880px) 极限分屏收敛块")
        self.assertIn(".top-btn-txt", narrow_m.group(1))

        # 3) <=1040px 指挥条必须切纵向并清除 #cmdExtraRow 右侧竖线
        cmd_m = re.search(r"@media\s*\(max-width:\s*1040px\)\s*\{([\s\S]*?)\n\}", no_comments)
        self.assertIsNotNone(cmd_m, "缺少 @media (max-width: 1040px) 指挥条纵向换行块")
        cmd_body = cmd_m.group(1)
        self.assertIn(".cmd-top", cmd_body)
        self.assertIn("flex-direction: column", cmd_body)
        self.assertIn("#cmdExtraRow", cmd_body)
        self.assertIn("border-right: none", cmd_body)

        # 4) openModal 必须统一调用 closeTopMoreMenu()，且不得残留绕过 closeTopMoreMenu 的手写 remove("open")
        self.assertRegex(self.html, r"function\s+openModal\s*\([^)]*\)\s*\{\s*closeTopMoreMenu\(\);")
        raw_removes = re.findall(r'topMoreMenu["\']\)\?\.classList\.remove\(["\']open["\']\)', self.html)
        self.assertEqual(
            len(raw_removes),
            1,
            f"仅允许 closeTopMoreMenu() 内部直接移除 topMoreMenu.open，实际命中 {len(raw_removes)} 处",
        )

    def test_l1_mobile_circular_dial_orb_and_single_line_ellipsis_logs(self):
        """手机端收起态正圆表盘（方案 B · 56px）与胶囊内部每条日志单行省略（...）静态契约守卫。"""
        no_comments = re.sub(r"/\*[\s\S]*?\*/", "", self.css)
        # 1) 桌面端默认隐藏移动端圆点表盘 DOM
        self.assertRegex(no_comments, r"\.island-mob-dial\s*\{\s*display\s*:\s*none\s*;\s*\}")
        self.assertIn('id="islandMobDial"', self.html)
        self.assertIn('id="islandDialArc"', self.html)
        self.assertIn('id="islandDialMain"', self.html)
        self.assertIn('id="islandDialSub"', self.html)
        self.assertIn(".island-dial-ring { animation: none !important; }", no_comments)

        # 2) 末尾 <=768px 块将收起态锁定为右下角 56×56px 正圆，且不再是长条形
        marker = "@media (max-width: 768px) {"
        idx = no_comments.rfind(marker)
        self.assertGreater(idx, 0)
        final_block = no_comments[idx:]
        self.assertRegex(
            final_block,
            r"\.orb-backdrop:not\(\.open\):not\(\.is-dragged\)\s*\{[^}]*left\s*:\s*auto\s*!important[^}]*right\s*:\s*16px\s*!important",
        )
        self.assertRegex(
            final_block,
            r"\.orb-backdrop:not\(\.open\)\s+\.status-orb\s*\{[^}]*width\s*:\s*56px[^}]*height\s*:\s*56px[^}]*border-radius\s*:\s*50%[^}]*overflow\s*:\s*visible",
        )
        self.assertRegex(
            final_block,
            r"\.orb-backdrop:not\(\.open\)\s+\.island-bar-left\s*,\s*\.orb-backdrop:not\(\.open\)\s+\.island-bar-right\s*\{[^}]*display\s*:\s*none\s*!important",
        )
        self.assertRegex(
            final_block,
            r"\.orb-backdrop:not\(\.open\)\s+\.island-mob-dial\s*\{[^}]*display\s*:\s*flex",
        )
        self.assertRegex(
            final_block,
            r"\.orb-backdrop\.open\s+\.status-orb\s*\{[^}]*overflow\s*:\s*hidden",
        )

        # 3) 胶囊内保活日志每条严格单行显示，超出使用 ... 省略（零折行）
        self.assertRegex(no_comments, r"\.orb-ka-drawer\s*\{[^}]*min-width\s*:\s*0")
        self.assertRegex(
            no_comments,
            r"\.orb-ka-line\s*\{[^}]*white-space\s*:\s*nowrap[^}]*overflow\s*:\s*hidden",
        )
        self.assertRegex(
            no_comments,
            r"\.orb-ka-msg\s*\{[^}]*min-width\s*:\s*0[^}]*overflow\s*:\s*hidden[^}]*text-overflow\s*:\s*ellipsis[^}]*white-space\s*:\s*nowrap",
        )
        self.assertRegex(
            no_comments,
            r"\.orb-ka-empty\s*\{[^}]*overflow\s*:\s*hidden[^}]*text-overflow\s*:\s*ellipsis[^}]*white-space\s*:\s*nowrap",
        )
        # 反例校验：禁止在 .orb-ka-line 上回退为 word-break: break-word 折行
        m_line = re.search(r"\.orb-ka-line\s*\{([^}]*)\}", no_comments)
        self.assertIsNotNone(m_line)
        self.assertNotIn("word-break", m_line.group(1))


class MobileIosUiSandboxExecutionTest(unittest.TestCase):
    def test_l2_mobile_tab_state_machine_scroll_resize_orb_and_escape_stack(self):
        """S2/S5/S7/S9/S10/S14/S17/S20：Node vm 真执行移动端核心状态机与交互时序。"""
        proc = subprocess.run(
            ["node", "-e", _MOBILE_IOS_SANDBOX_JS, str(HTML_PATH)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        res = json.loads(proc.stdout.strip().splitlines()[-1])

        # 1. 4-Tab 切换、互斥高亮与非法值回退
        self.assertEqual(res["initTab"], "machines")
        self.assertEqual(res["tabAfterLogs"], "logs")
        self.assertTrue(res["logDrawerOpenedOnLogsTab"])
        self.assertEqual(res["tabAfterGateway"], "gateway")
        self.assertEqual(res["navTitleGateway"], "网关")
        self.assertEqual(res["activeTabCountOnGateway"], 1)
        self.assertEqual(res["tabAfterInvalid"], "machines")

        # 2. 关闭弹窗停留在当前分舱，不被旧滚动逻辑弹回 machines
        self.assertEqual(res["tabAfterAccountModalClose"], "account")

        # 3. 滚动收敛滞回防抖与 390 <-> 1440 视口还原
        self.assertFalse(res["scrolledAt10"])
        self.assertTrue(res["scrolledAt50"])
        self.assertTrue(res["scrolledAt24Hysteresis"])
        self.assertFalse(res["scrolledAt8"])
        self.assertFalse(res["scrolledOnDesktopResize"])
        self.assertFalse(res["scrolledOnDesktopScroll"])
        self.assertEqual(res["tabRestoredBackToMobile"], "account")

        # 4. 跨分舱跳转联动
        self.assertEqual(res["tabAfterOpenLogsWithFilter"], "logs")
        self.assertEqual(res["logSourceAfterCrossTab"], "keepalive")
        self.assertEqual(res["tabAfterJumpToCloud"], "machines")

        # 4b. OCR 回归守卫：初始化版本同步、未保存设置弹窗拦截切舱、silentScroll 清除过期吸顶态
        self.assertEqual(res["initMobVersionText"], "v9.9.9 ›")
        self.assertFalse(res["dirtyTabSwitchAllowed"])
        self.assertEqual(res["tabWhenSettingsDirtyBlocked"], "account")
        self.assertTrue(res["settingsStillOpenWhenBlocked"])
        self.assertTrue(res["settingsDirtyConfirmShown"])
        self.assertTrue(res["forceTabSwitchAllowed"])
        self.assertEqual(res["tabAfterForceCloseSettings"], "logs")
        self.assertFalse(res["scrolledAfterSilentSwitchAtTop"])

        # 5. 窄屏 390×844 实时活动条夹紧（避开底部 4-Tab 栏）
        self.assertLessEqual(res["orbMobileClamped"]["x"], 390 - 320 - 10)
        self.assertLessEqual(res["orbMobileClamped"]["y"], 844 - 50 - 82)
        self.assertGreaterEqual(res["orbMobileClamped"]["y"], 52)

        # 6. 多层浮层 Escape 按 z-index 严格逐层关闭，且 stickyDock.is-menu-open 全路径同步清理
        self.assertTrue(res["dockRaisedOnMenuOpen"])
        self.assertFalse(res["dockRaisedAfterEsc"])
        self.assertFalse(res["dockRaisedAfterOrbOpen"])
        self.assertFalse(res["menuOpenAfterOrbOpen"])
        self.assertEqual(
            res["escTrace"],
            [
                "topMoreMenu_closed",
                "credClearConfirmModal_closed",
                "setupModal_closed",
                "configDrawer_closed",
                "orb_closed",
                "logExpanded_closed",
            ],
        )

    def test_l2_mobile_circular_dial_states_drag_clamp_and_single_line_logs(self):
        """Node vm 真执行：方案 B 表盘状态映射、倒计时覆盖、56px 圆点右缘拖拽夹紧与保活日志单行省略渲染。"""
        proc = subprocess.run(
            ["node", "-e", _MOBILE_DIAL_AND_SINGLE_LINE_LOG_JS, str(HTML_PATH)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        res = json.loads(proc.stdout.strip().splitlines()[-1])

        # 1) 方案 B 圆点各运行态映射
        self.assertEqual(res["dialOnline"], {"main": "G4", "sub": "02:18"})
        self.assertEqual(res["dialMulti"], {"main": "2/3", "sub": "04:12"})
        self.assertEqual(res["dialDeploy"], {"main": "A100", "sub": "3/5"})
        self.assertEqual(res["dialAcquiring"], {"main": "抢卡", "sub": "01:05"})
        self.assertEqual(res["dialDanger"], {"main": "异常", "sub": "排查"})
        self.assertEqual(res["dialCountdownSub"], "28s")
        self.assertEqual(res["dialCountdownClearedSub"], "02:18")
        self.assertIn(" ", res["dialArcDash"])
        self.assertEqual(res["btnCloseMobileText"], "缩回圆点")
        self.assertEqual(res["btnCloseDesktopText"], "缩回胶囊")

        # 2) 56×56px 小圆点在 390×844 手机端可拖到最右侧 x = 390 - 56 - 10 = 324（不再被旧 180px 锁死在 200）
        self.assertEqual(res["dotClampedRight"]["x"], 324)
        self.assertEqual(res["dotClampedRight"]["y"], 844 - 56 - 82)
        self.assertGreater(res["dotClampedRight"]["x"], 200)

        # 3) 保活日志保留最近 3 条、每条均为单行 .orb-ka-msg（换行符已压平，含完整 title 提示）
        self.assertEqual(res["kaLineCount"], 3)
        self.assertNotIn("\n", res["kaRenderedHtml"])
        self.assertIn('class="orb-ka-msg orb-ka-txt-ok"', res["kaRenderedHtml"])
        self.assertIn('class="orb-ka-sess"', res["kaRenderedHtml"])
        self.assertIn("line1 line2 line3", res["kaRenderedHtml"])
        self.assertIn('title="[09:41:02] [g4-ninfer] line1 line2 line3', res["kaRenderedHtml"])
        self.assertIn('class="orb-ka-empty', res["kaEmptyHtml"])
        self.assertIn('class="orb-ka-empty orb-ka-txt-err"', res["kaErrorHtml"])


_MOBILE_IOS_SANDBOX_JS = r"""
const fs = require("fs");
const vm = require("vm");
const html = fs.readFileSync(process.argv[1], "utf8");
const scripts = [...html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1]);

const elems = new Map();
const docListeners = new Map();
const winListeners = new Map();

function makeEl(id, extra = {}) {
  if (id && elems.has(id)) return elems.get(id);
  const classes = new Set(extra.classes || []);
  const attrs = Object.assign({}, extra.attrs || {});
  const listeners = new Map();
  const el = {
    id: id || "",
    textContent: extra.textContent || "",
    innerHTML: "",
    value: "",
    checked: false,
    disabled: false,
    title: "",
    style: {},
    dataset: Object.assign({}, extra.dataset || {}),
    _zIndex: extra.zIndex || 0,
    classList: {
      add: (...c) => c.forEach(x => classes.add(x)),
      remove: (...c) => c.forEach(x => classes.delete(x)),
      toggle: (c, f) => (f === undefined ? (classes.has(c) ? classes.delete(c) : classes.add(c)) : (f ? classes.add(c) : classes.delete(c))),
      contains: c => classes.has(c),
    },
    setAttribute: (k, v) => { attrs[k] = String(v); },
    removeAttribute: k => { delete attrs[k]; },
    getAttribute: k => (k in attrs ? attrs[k] : ""),
    addEventListener: (ev, fn) => {
      if (!listeners.has(ev)) listeners.set(ev, []);
      listeners.get(ev).push(fn);
    },
    dispatchEvent: ev => {
      (listeners.get(ev.type) || []).forEach(fn => fn(ev));
    },
    click: () => {
      if (typeof el.onclick === "function") el.onclick({ currentTarget: el, stopPropagation() {} });
      (listeners.get("click") || []).forEach(fn => fn({ currentTarget: el, stopPropagation() {} }));
    },
    querySelectorAll: () => [],
    querySelector: () => null,
    closest: () => null,
    insertAdjacentHTML: () => {},
    appendChild: () => {},
    remove: () => {},
    getBoundingClientRect: () => ({ width: 320, height: 50, left: 0, top: 0, right: 320, bottom: 50 }),
    scrollIntoView: () => {},
    focus: () => {},
    contains: () => false,
  };
  if (id) elems.set(id, el);
  return el;
}

const mobTabBtns = ["machines", "logs", "gateway", "account"].map(t =>
  makeEl(`mobTab_${t}`, { classes: t === "machines" ? ["mob-tab-btn", "active"] : ["mob-tab-btn"], dataset: { mobTab: t } })
);

const bodyEl = makeEl("__body");
const topMoreMenu = makeEl("topMoreMenu");
const setupModal = makeEl("setupModal", { classes: ["modal-backdrop"], zIndex: 900 });
const settingsModal = makeEl("settingsModal", { classes: ["modal-backdrop"], zIndex: 950 });
const credClearModal = makeEl("credClearConfirmModal", { classes: ["modal-backdrop"], zIndex: 1100 });
const selftestModal = makeEl("selftestModal", { classes: ["modal-backdrop"], zIndex: 900 });
const allModals = [setupModal, settingsModal, credClearModal, selftestModal];
makeEl("btnVersionUpdate", { textContent: "v9.9.9" });

const storage = new Map();
const winObj = {
  innerWidth: 390,
  innerHeight: 844,
  scrollY: 0,
  pageYOffset: 0,
  location: { hostname: "127.0.0.1", port: "18889", protocol: "http:", origin: "http://127.0.0.1:18889" },
  matchMedia: () => ({ matches: false, addEventListener: () => {} }),
  scrollTo: () => {},
  addEventListener: (ev, fn) => {
    if (!winListeners.has(ev)) winListeners.set(ev, []);
    winListeners.get(ev).push(fn);
  },
  dispatchEvent: ev => {
    (winListeners.get(ev.type) || []).forEach(fn => fn(ev));
  },
};

const docObj = {
  body: bodyEl,
  documentElement: makeEl("__root"),
  title: "",
  hidden: false,
  activeElement: null,
  getElementById: id => makeEl(id),
  querySelector: sel => {
    if (sel === ".modal-backdrop.open") return allModals.find(m => m.classList.contains("open")) || null;
    return null;
  },
  querySelectorAll: sel => {
    if (sel === "#mobileBottomNav .mob-tab-btn") return mobTabBtns;
    if (sel === ".modal-backdrop.open") return allModals.filter(m => m.classList.contains("open"));
    return [];
  },
  addEventListener: (ev, fn) => {
    if (!docListeners.has(ev)) docListeners.set(ev, []);
    docListeners.get(ev).push(fn);
  },
  createElement: () => makeEl(""),
};

const sandbox = {
  console,
  Math,
  Number,
  String,
  Boolean,
  Array,
  Object,
  Date,
  JSON,
  Set,
  Map,
  RegExp,
  Promise,
  Error,
  URL,
  CSS: { escape: s => String(s) },
  setTimeout: () => 1,
  clearTimeout: () => {},
  setInterval: () => 1,
  clearInterval: () => {},
  requestAnimationFrame: fn => { fn(); return 1; },
  cancelAnimationFrame: () => {},
  localStorage: {
    getItem: k => (storage.has(k) ? storage.get(k) : null),
    setItem: (k, v) => storage.set(k, String(v)),
    removeItem: k => storage.delete(k),
  },
  navigator: { clipboard: { writeText: async () => {} } },
  Event: class Event { constructor(type) { this.type = type; } },
  fetch: async () => ({
    ok: true,
    status: 200,
    headers: { get: () => "" },
    json: async () => ({ ok: true, logs: [] }),
    text: async () => "{}",
  }),
  getComputedStyle: el => ({ zIndex: String(el && el._zIndex ? el._zIndex : 0), display: "block" }),
  window: winObj,
  document: docObj,
};
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(scripts[1], sandbox);
const App = vm.runInContext("App", sandbox);

// 触发 DOMContentLoaded 完成初始化事件绑定（包括 Escape 与 resize 监听）
(docListeners.get("DOMContentLoaded") || []).forEach(fn => fn());

const initTab = bodyEl.dataset.mobileTab;
const initMobVersionText = makeEl("iosMobVersionVal").textContent;

sandbox.setMobileTab("logs");
const tabAfterLogs = bodyEl.dataset.mobileTab;
const logDrawerOpenedOnLogsTab = Boolean(App.logDrawerOpen);

sandbox.setMobileTab("gateway");
const tabAfterGateway = bodyEl.dataset.mobileTab;
const navTitleGateway = makeEl("iosNavInlineTitle").textContent;
const activeTabCountOnGateway = mobTabBtns.filter(b => b.classList.contains("active") && b.getAttribute("aria-current") === "page").length;

sandbox.setMobileTab("invalid-tab-name");
const tabAfterInvalid = bodyEl.dataset.mobileTab;

// 在 account 分舱打开再关闭 setupModal，必须留在 account
sandbox.setMobileTab("account");
sandbox.openModal("setupModal");
sandbox.closeModal("setupModal");
const tabAfterAccountModalClose = bodyEl.dataset.mobileTab;

// 滚动收敛滞回与 390 <-> 1440 视口还原
winObj.innerWidth = 390;
winObj.scrollY = 10;
sandbox.syncMobileNavScrollState();
const scrolledAt10 = bodyEl.classList.contains("ios-nav-scrolled");

winObj.scrollY = 50;
sandbox.syncMobileNavScrollState();
const scrolledAt50 = bodyEl.classList.contains("ios-nav-scrolled");

winObj.scrollY = 24;
sandbox.syncMobileNavScrollState();
const scrolledAt24Hysteresis = bodyEl.classList.contains("ios-nav-scrolled");

winObj.scrollY = 8;
sandbox.syncMobileNavScrollState();
const scrolledAt8 = bodyEl.classList.contains("ios-nav-scrolled");

winObj.scrollY = 80;
sandbox.syncMobileNavScrollState();
winObj.innerWidth = 1440;
winObj.dispatchEvent({ type: "resize" });
const scrolledOnDesktopResize = bodyEl.classList.contains("ios-nav-scrolled");

winObj.scrollY = 120;
sandbox.syncMobileNavScrollState();
const scrolledOnDesktopScroll = bodyEl.classList.contains("ios-nav-scrolled");

winObj.innerWidth = 390;
winObj.scrollY = 0;
winObj.dispatchEvent({ type: "resize" });
const tabRestoredBackToMobile = bodyEl.dataset.mobileTab;

// 跨分舱跳转联动
sandbox.openLogsWithFilter("keepalive", "all");
const tabAfterOpenLogsWithFilter = bodyEl.dataset.mobileTab;
const logSourceAfterCrossTab = App.logSource;

sandbox.jumpToCloudInstances("default");
const tabAfterJumpToCloud = bodyEl.dataset.mobileTab;

// 未保存设置弹窗打开时，切分舱不得提前切换底层 Tab
sandbox.setMobileTab("account");
settingsModal.classList.add("open");
App.settingsInitialSnapshot = "";
App.settingsModalDirty = true;
const dirtyTabSwitchAllowed = sandbox.setMobileTab("logs");
const tabWhenSettingsDirtyBlocked = bodyEl.dataset.mobileTab;
const settingsStillOpenWhenBlocked = settingsModal.classList.contains("open");
const settingsDirtyConfirmShown = settingsModal.classList.contains("is-dirty-confirming");
const forceTabSwitchAllowed = sandbox.setMobileTab("logs", { forceCloseModals: true });
const tabAfterForceCloseSettings = bodyEl.dataset.mobileTab;

// silentScroll 切舱到位于顶部的新分舱时，必须同步清除旧分舱残留的 ios-nav-scrolled
winObj.innerWidth = 390;
winObj.scrollY = 80;
sandbox.syncMobileNavScrollState();
winObj.scrollY = 0;
sandbox.setMobileTab("machines", { silentScroll: true });
const scrolledAfterSilentSwitchAtTop = bodyEl.classList.contains("ios-nav-scrolled");

// 窄屏 390×844 实时活动条夹紧
const orbMobileClamped = sandbox.clampOrbPositionValues(999, 999);

// 顶栏更多菜单层叠上下文提升与全路径关闭清理（Esc / openStatusOrb）
const stickyDock = makeEl("stickyDock");
const btnTopMore = makeEl("btnTopMore");
btnTopMore.dispatchEvent({ type: "click", stopPropagation() {}, currentTarget: btnTopMore });
const dockRaisedOnMenuOpen = stickyDock.classList.contains("is-menu-open") && topMoreMenu.classList.contains("open");
sandbox.openStatusOrb();
const dockRaisedAfterOrbOpen = stickyDock.classList.contains("is-menu-open");
const menuOpenAfterOrbOpen = topMoreMenu.classList.contains("open");

// 多层浮层 Escape 按 z-index 严格逐层关闭
topMoreMenu.classList.add("open");
stickyDock.classList.add("is-menu-open");
setupModal.classList.add("open");
credClearModal.classList.add("open");
App.configDrawerOpen = true;
makeEl("configDrawerBackdrop").classList.add("open");
App.orbOpen = true;
App.logExpanded = true;

const fireEsc = () => (docListeners.get("keydown") || []).forEach(fn => fn({ key: "Escape" }));
const escTrace = [];

fireEsc();
const dockRaisedAfterEsc = stickyDock.classList.contains("is-menu-open");
if (!topMoreMenu.classList.contains("open") && credClearModal.classList.contains("open")) escTrace.push("topMoreMenu_closed");
fireEsc();
if (!credClearModal.classList.contains("open") && setupModal.classList.contains("open")) escTrace.push("credClearConfirmModal_closed");
fireEsc();
if (!setupModal.classList.contains("open") && App.configDrawerOpen) escTrace.push("setupModal_closed");
fireEsc();
if (!App.configDrawerOpen && App.orbOpen) escTrace.push("configDrawer_closed");
fireEsc();
if (!App.orbOpen && App.logExpanded) escTrace.push("orb_closed");
fireEsc();
if (!App.logExpanded) escTrace.push("logExpanded_closed");

console.log(JSON.stringify({
  initTab,
  tabAfterLogs,
  logDrawerOpenedOnLogsTab,
  tabAfterGateway,
  navTitleGateway,
  activeTabCountOnGateway,
  tabAfterInvalid,
  tabAfterAccountModalClose,
  scrolledAt10,
  scrolledAt50,
  scrolledAt24Hysteresis,
  scrolledAt8,
  scrolledOnDesktopResize,
  scrolledOnDesktopScroll,
  tabRestoredBackToMobile,
  tabAfterOpenLogsWithFilter,
  logSourceAfterCrossTab,
  tabAfterJumpToCloud,
  initMobVersionText,
  dirtyTabSwitchAllowed,
  tabWhenSettingsDirtyBlocked,
  settingsStillOpenWhenBlocked,
  settingsDirtyConfirmShown,
  forceTabSwitchAllowed,
  tabAfterForceCloseSettings,
  scrolledAfterSilentSwitchAtTop,
  orbMobileClamped,
  dockRaisedOnMenuOpen,
  dockRaisedAfterEsc,
  dockRaisedAfterOrbOpen,
  menuOpenAfterOrbOpen,
  escTrace,
}));
"""

_MOBILE_DIAL_AND_SINGLE_LINE_LOG_JS = r"""
const fs = require("fs");
const vm = require("vm");
const html = fs.readFileSync(process.argv[1], "utf8");
const scripts = [...html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1]);

const elems = new Map();
function makeEl(id) {
  if (id && elems.has(id)) return elems.get(id);
  const classes = new Set();
  const attrs = {};
  const el = {
    id: id || "",
    textContent: "",
    innerHTML: "",
    value: "",
    title: "",
    style: {},
    dataset: {},
    options: [],
    classList: {
      add: (...c) => c.forEach(x => classes.add(x)),
      remove: (...c) => c.forEach(x => classes.delete(x)),
      toggle: (c, f) => (f === undefined ? (classes.has(c) ? classes.delete(c) : classes.add(c)) : (f ? classes.add(c) : classes.delete(c))),
      contains: c => classes.has(c),
    },
    setAttribute: (k, v) => { attrs[k] = String(v); },
    getAttribute: k => (k in attrs ? attrs[k] : ""),
    addEventListener: () => {},
    querySelectorAll: () => [],
    querySelector: () => null,
    appendChild: () => {},
    getBoundingClientRect: () => ({ width: 56, height: 56, left: 0, top: 0, right: 56, bottom: 56 }),
  };
  if (id) elems.set(id, el);
  return el;
}

const winObj = {
  innerWidth: 390,
  innerHeight: 844,
  scrollY: 0,
  pageYOffset: 0,
  location: { hostname: "127.0.0.1", port: "18889", protocol: "http:", origin: "http://127.0.0.1:18889" },
  matchMedia: () => ({ matches: false, addEventListener: () => {} }),
  addEventListener: () => {},
};
const docObj = {
  body: makeEl("__body"),
  documentElement: makeEl("__root"),
  getElementById: id => makeEl(id),
  querySelector: () => null,
  querySelectorAll: () => [],
  addEventListener: () => {},
  createElement: () => makeEl(""),
};

const sandbox = {
  console, Math, Number, String, Boolean, Array, Object, Date, JSON, Set, Map, RegExp, Promise, Error, URL,
  setTimeout: () => 1, clearTimeout: () => {}, setInterval: () => 1, clearInterval: () => {},
  requestAnimationFrame: fn => { fn(); return 1; }, cancelAnimationFrame: () => {},
  localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
  navigator: { clipboard: { writeText: async () => {} } },
  fetch: async () => ({ ok: true, status: 200, headers: { get: () => "" }, json: async () => ({ ok: true }), text: async () => "{}" }),
  getComputedStyle: () => ({ zIndex: "0", display: "block" }),
  window: winObj,
  document: docObj,
};
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(scripts[1], sandbox);
const App = vm.runInContext("App", sandbox);

// 1) resolveOrbMobileDialState 各核心状态
App.running = true;
App.acquiring = false;
App.hasOrphan = false;
const sOnline = sandbox.resolveOrbMobileDialState({
  hasAnyMach: true, deployingMode: false, modelOk: true, kaOk: true, gpuTag: "G4",
  targetN: 1, onlineN: 1, acquiringN: 0, pausedCount: 0, stalledCount: 0, plannedCount: 1,
  activeCount: 1, orphanCount: 0, hasManaged: true, kaRecovering: false, maintActive: false,
  pos: 5, clockStr: "02:18:45", liveUsed: 8325, maxUsageSeconds: 0, maxConsCu: 0, consumedCu: 0, ruHasVal: false,
});
const sMulti = sandbox.resolveOrbMobileDialState({
  hasAnyMach: true, deployingMode: false, modelOk: true, kaOk: true, gpuTag: "G4",
  targetN: 3, onlineN: 2, acquiringN: 0, pausedCount: 0, stalledCount: 0, plannedCount: 3,
  activeCount: 2, orphanCount: 0, hasManaged: true, kaRecovering: false, maintActive: false,
  pos: 5, clockStr: "00:04:12", liveUsed: 252, maxUsageSeconds: 0, maxConsCu: 0, consumedCu: 0, ruHasVal: false,
});
const sDeploy = sandbox.resolveOrbMobileDialState({
  hasAnyMach: true, deployingMode: true, modelOk: false, kaOk: false, gpuTag: "A100",
  targetN: 1, onlineN: 0, acquiringN: 0, pausedCount: 0, stalledCount: 0, plannedCount: 1,
  activeCount: 1, orphanCount: 0, hasManaged: true, kaRecovering: false, maintActive: false,
  pos: 3, clockStr: "00:02:10", liveUsed: 0, maxUsageSeconds: 0, maxConsCu: 0, consumedCu: 0, ruHasVal: false,
});
const sAcq = sandbox.resolveOrbMobileDialState({
  hasAnyMach: false, deployingMode: false, modelOk: false, kaOk: false, gpuTag: "GPU",
  targetN: 1, onlineN: 0, acquiringN: 1, pausedCount: 0, stalledCount: 0, plannedCount: 1,
  activeCount: 0, orphanCount: 0, hasManaged: false, kaRecovering: false, maintActive: false,
  pos: 1, clockStr: "00:01:05", liveUsed: 0, maxUsageSeconds: 0, maxConsCu: 0, consumedCu: 0, ruHasVal: false,
});
const sDanger = sandbox.resolveOrbMobileDialState({
  hasAnyMach: true, deployingMode: false, modelOk: false, kaOk: false, gpuTag: "G4",
  targetN: 1, onlineN: 0, acquiringN: 0, pausedCount: 0, stalledCount: 0, plannedCount: 1,
  activeCount: 1, orphanCount: 0, hasManaged: true, kaRecovering: false, maintActive: false,
  pos: 5, clockStr: "01:00:00", liveUsed: 3600, maxUsageSeconds: 0, maxConsCu: 0, consumedCu: 0, ruHasVal: false,
});

// 倒计时覆盖圆点副行 + 进度环 dasharray 同步
App.online = true;
App.hasMachine = true;
App.orbOpen = false;
App.orbReopenSec = 30;
App.orbDismissedAt = Date.now() - 2000;
App._orbDialBase = sOnline;
sandbox.updateOrbReopenCountdownUi();
const dialCountdownSub = makeEl("islandDialSub").textContent;
const dialArcDash = makeEl("islandDialArc").getAttribute("stroke-dasharray");
App.orbReopenSec = 0;
sandbox.updateOrbReopenCountdownUi();
const dialCountdownClearedSub = makeEl("islandDialSub").textContent;

// 手机端/桌面端关闭文案同步
App.publicHealth = { ok: true };
App.keepalive = { process_running: true, count: 3 };
winObj.innerWidth = 390;
sandbox.updateStatusOrbContent();
const btnCloseMobileText = makeEl("btnOrbClose").textContent;
winObj.innerWidth = 1280;
sandbox.updateStatusOrbContent();
const btnCloseDesktopText = makeEl("btnOrbClose").textContent;

// 2) 56×56px 小圆点拖拽夹紧（390×844）
winObj.innerWidth = 390;
winObj.innerHeight = 844;
App.orbOpen = false;
const dotClampedRight = sandbox.clampOrbPositionValues(999, 999);

// 3) 保活日志单行省略渲染（保留最近 3 条、压平内嵌换行）
App.orbOpen = true;
App.orbKaState = "ready";
App.orbKaError = "";
App.orbKaLogs = [
  { time: "09:35:00", session: "g4-ninfer", tag: "OK", text: "old-entry-should-drop" },
  { time: "09:37:00", session: "g4-ninfer", tag: "OK", text: "heartbeat ok #1" },
  { time: "09:39:00", session: "g4-ninfer", tag: "WARN", text: "retry latency high 1420ms" },
  { time: "09:41:02", session: "g4-ninfer", tag: "OK", text: "line1\nline2\r\nline3 very long heartbeat details exceeding narrow screen width" },
];
sandbox.renderOrbKaDrawer(true);
const kaRenderedHtml = makeEl("orbKaDrawerBody").innerHTML;
const kaLineCount = (kaRenderedHtml.match(/class="orb-ka-line"/g) || []).length;

App.orbKaLogs = [];
App.orbKaState = "ready";
sandbox.renderOrbKaDrawer(true);
const kaEmptyHtml = makeEl("orbKaDrawerBody").innerHTML;

App.orbKaState = "error";
App.orbKaError = "timeout\ndetails";
sandbox.renderOrbKaDrawer(true);
const kaErrorHtml = makeEl("orbKaDrawerBody").innerHTML;

console.log(JSON.stringify({
  dialOnline: { main: sOnline.main, sub: sOnline.sub },
  dialMulti: { main: sMulti.main, sub: sMulti.sub },
  dialDeploy: { main: sDeploy.main, sub: sDeploy.sub },
  dialAcquiring: { main: sAcq.main, sub: sAcq.sub },
  dialDanger: { main: sDanger.main, sub: sDanger.sub },
  dialCountdownSub,
  dialCountdownClearedSub,
  dialArcDash,
  btnCloseMobileText,
  btnCloseDesktopText,
  dotClampedRight,
  kaLineCount,
  kaRenderedHtml,
  kaEmptyHtml,
  kaErrorHtml,
}));
"""


if __name__ == "__main__":
    unittest.main()
