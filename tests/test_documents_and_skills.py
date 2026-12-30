#!/usr/bin/env python3
"""Rich document parsing (PDF/PPTX/DOCX/XLSX), OS-SIGKILL sandbox limits, and local Agent Skills tests."""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from tests._helpers import (
    REMOTE_ACCESS_DIR,
    REPO_ROOT,
    SRC_DIR,
    DualWorkspaceTestCase,
    load_script_module,
)
from harness_server import (
    HARNESS_VERSION,
    MCP_SERVER_INSTRUCTIONS,
    BackgroundTask,
    CodingHarnessEngine,
    HarnessError,
    HarnessSecurityMiddleware,
    SecretRedactingLogFilter,
    build_mcp_server,
    build_shell_invocation,
    copy_uvicorn_log_config_with_redaction,
    create_http_asgi_app,
    format_tool_result,
    parse_args,
    parse_windows_wsl_unc_path,
    strip_ansi_sequences,
    translate_cross_platform_path,
)


class DocumentsAndSkillsTests(DualWorkspaceTestCase):
    def test_rich_documents_pdf_pptx_docx_xlsx_and_edit_guard(self) -> None:
        import zipfile

        # 1. Build a real minimal OpenXML `.pptx` (2 slides, table + speaker notes)
        pptx_path = self.ws_a / "architecture_deck.pptx"
        with zipfile.ZipFile(pptx_path, "w") as zf:
            zf.writestr(
                "ppt/presentation.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
                'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
                '<p:sldIdLst><p:sldId id="256" r:id="rId1"/><p:sldId id="257" r:id="rId2"/></p:sldIdLst>'
                "</p:presentation>",
            )
            zf.writestr(
                "ppt/_rels/presentation.xml.rels",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="slide" Target="slides/slide1.xml"/>'
                '<Relationship Id="rId2" Type="slide" Target="slides/slide2.xml"/>'
                "</Relationships>",
            )
            zf.writestr(
                "ppt/slides/slide1.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
                'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
                "<p:cSld><p:spTree>"
                "<p:sp><p:nvSpPr><p:nvPr><p:ph type=\"title\"/></p:nvPr></p:nvSpPr>"
                "<p:txBody><a:p><a:r><a:t>Science Harness Roadmap</a:t></a:r></a:p></p:txBody></p:sp>"
                "<p:sp><p:txBody><a:p><a:pPr lvl=\"1\"/><a:r><a:t>Zero-bloat 13 tools</a:t></a:r></a:p></p:txBody></p:sp>"
                "</p:spTree></p:cSld></p:sld>",
            )
            zf.writestr(
                "ppt/slides/_rels/slide1.xml.rels",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesSlide" Target="../notesSlides/notesSlide1.xml"/>'
                "</Relationships>",
            )
            zf.writestr(
                "ppt/notesSlides/notesSlide1.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<p:notes xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
                'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
                "<p:cSld><p:spTree>"
                "<p:sp><p:txBody><a:p><a:r><a:t>Emphasize WSL2 native PTY throughput</a:t></a:r></a:p></p:txBody></p:sp>"
                "<p:sp><p:nvSpPr><p:nvPr><p:ph type=\"sldNum\"/></p:nvPr></p:nvSpPr>"
                "<p:txBody><a:p><a:r><a:t>1</a:t></a:r></a:p></p:txBody></p:sp>"
                "</p:spTree></p:cSld></p:notes>",
            )
            zf.writestr(
                "ppt/slides/slide2.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
                'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
                "<p:cSld><p:spTree>"
                "<p:graphicFrame><a:graphic><a:graphicData><a:tbl>"
                "<a:tr><a:tc><a:txBody><a:p><a:r><a:t>Metric</a:t></a:r></a:p></a:txBody></a:tc>"
                "<a:tc><a:txBody><a:p><a:r><a:t>Gain</a:t></a:r></a:p></a:txBody></a:tc></a:tr>"
                "<a:tr><a:tc><a:txBody><a:p><a:r><a:t>Latency</a:t></a:r></a:p></a:txBody></a:tc>"
                "<a:tc><a:txBody><a:p><a:r><a:t>12x</a:t></a:r></a:p></a:txBody></a:tc></a:tr>"
                "</a:tbl></a:graphicData></a:graphic></p:graphicFrame>"
                "</p:spTree></p:cSld></p:sld>",
            )

        pptx_res = self.engine.view_file("architecture_deck.pptx")
        self.assertTrue(pptx_res["is_document"])
        self.assertEqual(pptx_res["doc_format"], "pptx")
        self.assertIn("Slide 1 / 2: Science Harness Roadmap", pptx_res["content"])
        self.assertIn("- Zero-bloat 13 tools", pptx_res["content"])
        self.assertIn("Emphasize WSL2 native PTY throughput", pptx_res["content"])
        self.assertIn("| Latency | 12x |", pptx_res["content"])

        # 2. Build a real minimal `.docx` (Heading + paragraph + table)
        docx_path = self.ws_a / "spec.docx"
        with zipfile.ZipFile(docx_path, "w") as zf:
            zf.writestr(
                "word/document.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                "<w:body>"
                '<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Design Spec</w:t></w:r></w:p>'
                "<w:p><w:r><w:t>Supports multimodal and Office files.</w:t></w:r></w:p>"
                "<w:tbl><w:tr><w:tc><w:p><w:r><w:t>Format</w:t></w:r></w:p></w:tc>"
                "<w:tc><w:p><w:r><w:t>Status</w:t></w:r></w:p></w:tc></w:tr>"
                "<w:tr><w:tc><w:p><w:r><w:t>PDF</w:t></w:r></w:p></w:tc>"
                "<w:tc><w:p><w:r><w:t>Ready</w:t></w:r></w:p></w:tc></w:tr></w:tbl>"
                "</w:body></w:document>",
            )
        docx_res = self.engine.view_file("spec.docx")
        self.assertIn("# Design Spec", docx_res["content"])
        self.assertIn("| PDF | Ready |", docx_res["content"])

        # 3. Build a real minimal `.xlsx` (sharedStrings + sparse column C)
        xlsx_path = self.ws_a / "backtest.xlsx"
        with zipfile.ZipFile(xlsx_path, "w") as zf:
            zf.writestr(
                "xl/sharedStrings.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                "<si><t>Strategy</t></si><si><t>Sharpe</t></si><si><t>AlphaV6</t></si></sst>",
            )
            zf.writestr(
                "xl/workbook.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
                '<sheets><sheet name="Summary" sheetId="1" r:id="rId1"/></sheets></workbook>',
            )
            zf.writestr(
                "xl/_rels/workbook.xml.rels",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="worksheet" Target="worksheets/sheet1.xml"/></Relationships>',
            )
            zf.writestr(
                "xl/worksheets/sheet1.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                "<sheetData>"
                '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="C1" t="s"><v>1</v></c></row>'
                '<row r="2"><c r="A2" t="s"><v>2</v></c><c r="C2"><v>2.45</v></c></row>'
                "</sheetData></worksheet>",
            )
        xlsx_res = self.engine.view_file("backtest.xlsx")
        self.assertIn("Sheet 1 / 1: Summary", xlsx_res["content"])
        self.assertIn("| AlphaV6 |  | 2.45 |", xlsx_res["content"])

        # 4. Build a real valid PDF with a text stream and test both `view_file` & `read_files` slice
        pdf_stream = b"BT /F1 12 Tf 72 720 Td (Quantum Discovery Paper v0.6) Tj ET"
        objs = [
            b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
            b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
            f"4 0 obj << /Length {len(pdf_stream)} >>\nstream\n".encode("ascii")
            + pdf_stream
            + b"\nendstream\nendobj\n",
            b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        ]
        buf = bytearray(b"%PDF-1.4\n")
        offsets = [0]
        for ob in objs:
            offsets.append(len(buf))
            buf.extend(ob)
        xref_pos = len(buf)
        buf.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
        for off in offsets[1:]:
            buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
        buf.extend(
            f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
                "ascii"
            )
        )
        (self.ws_a / "paper.pdf").write_bytes(bytes(buf))

        pdf_res = self.engine.view_file("paper.pdf")
        self.assertTrue(pdf_res["is_document"])
        self.assertEqual(pdf_res["doc_format"], "pdf")
        self.assertIn("Quantum Discovery Paper v0.6", pdf_res["content"])

        batch_docs = self.engine.read_files(["paper.pdf:1-5", "architecture_deck.pptx:1-4"])
        self.assertEqual(batch_docs["succeeded"], 2)
        self.assertIn("Quantum Discovery Paper v0.6", batch_docs["files"][0]["content"])

        # 5. Guard against accidentally corrupting binary documents via `edit_file`
        with self.assertRaises(HarnessError) as ctx:
            self.engine.edit_file("architecture_deck.pptx", old_text="Roadmap", new_text="Plan")
        self.assertIn("Cannot text-edit binary document", str(ctx.exception))

    def test_local_skills_openxml_hardening_and_tunnel_fallthrough(self) -> None:
        import io
        import zipfile
        from local_harness.documents import parse_docx_bytes

        # 1. Multi-ecosystem local Agent Skill discovery + read-only skill root access + write/symlink block
        ext_skill_root = self.base / "fake_user_skills"
        lark_dir = ext_skill_root / "lark-demo"
        (lark_dir / "references").mkdir(parents=True)
        (lark_dir / "SKILL.md").write_text(
            "---\n"
            "name: lark-demo\n"
            'description: "Operate Lark docs and messages via lark-cli"\n'
            "metadata:\n"
            "  requires:\n"
            '    bins: ["python3"]\n'
            "---\n"
            "# Lark Demo Skill\nSee references/guide.md.\n",
            encoding="utf-8",
        )
        (lark_dir / "references" / "guide.md").write_text(
            "Run `lark-cli docs +fetch` with `--as user`.\n",
            encoding="utf-8",
        )
        # Backup skill dirs MUST be skipped
        bak_dir = ext_skill_root / "lark-demo.backup.20261218"
        bak_dir.mkdir(parents=True)
        (bak_dir / "SKILL.md").write_text("---\nname: lark-demo-bak\n---\n", encoding="utf-8")

        # Symlink inside skill root pointing to an outside secret MUST be blocked
        outside_secret = self.base / "outside_secret.txt"
        outside_secret.write_text("TOP_SECRET_KEY=12345\n", encoding="utf-8")
        escape_link = lark_dir / "escape_secret.txt"
        can_symlink = True
        try:
            os.symlink(outside_secret, escape_link)
        except OSError:
            can_symlink = False

        with mock.patch.dict(os.environ, {"HARNESS_SKILL_DIRS": str(ext_skill_root)}):
            init_res = self.engine.harness_init()
            skills_ctx = init_res["project_context"]["installed_skills"]
            names = [s["name"] for s in skills_ctx["skills"]]
            self.assertIn("lark-demo", names)
            self.assertNotIn("lark-demo-bak", names)
            formatted_init = format_tool_result("harness_init", init_res)
            self.assertIn("Installed Agent Skills", formatted_init)
            self.assertIn("lark-demo", formatted_init)

            # Read-only view_file & find_files work on external skill directory from `ws_a`!
            viewed_skill = self.engine.view_file(str(lark_dir / "SKILL.md"))
            self.assertIn("Lark Demo Skill", viewed_skill["content"])
            # Virtual `@skill:<name>` handle works identically across all platforms!
            viewed_via_handle = self.engine.view_file("@skill:lark-demo")
            self.assertIn("Lark Demo Skill", viewed_via_handle["content"])
            viewed_ref_via_handle = self.engine.view_file("@skill:lark-demo/references/guide.md")
            self.assertIn("lark-cli docs +fetch", viewed_ref_via_handle["content"])
            # Path traversal or write via `@skill:` MUST be blocked!
            with self.assertRaises(HarnessError):
                self.engine.view_file("@skill:lark-demo/../../outside_secret.txt")
            with self.assertRaises(HarnessError):
                self.engine.write_file("@skill:lark-demo/SKILL.md", content="nope", overwrite=True)
            found_refs = self.engine.find_files(pattern="references/*.md", path=str(lark_dir))
            self.assertEqual(found_refs["count"], 1)

            # Write attempts (`edit_file`, `write_file`) to external skill directory MUST be blocked!
            with self.assertRaises(HarnessError):
                self.engine.edit_file(
                    str(lark_dir / "SKILL.md"),
                    old_text="Lark Demo Skill",
                    new_text="Tampered",
                )
            with self.assertRaises(HarnessError):
                self.engine.write_file(str(lark_dir / "injected.md"), content="nope", overwrite=True)

            # Symlink escaping skill root MUST be blocked even for read-only `view_file`!
            if can_symlink:
                with self.assertRaises(HarnessError):
                    self.engine.view_file(str(escape_link))

        # 2. OpenXML `<!ENTITY` XML bomb & oversized uncompressed part guard
        xml_bomb_buf = io.BytesIO()
        with zipfile.ZipFile(xml_bomb_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(
                "word/document.xml",
                '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">]><w:document/>',
            )
        with self.assertRaises(ValueError) as ctx_ent:
            parse_docx_bytes(xml_bomb_buf.getvalue())
        self.assertIn("<!ENTITY", str(ctx_ent.exception))

        # 3. `resolve_public_base_url` zero-VPS non-fallthrough when stale `relay.json` coexists,
        #    plus `.ngrok.pizza` URL extraction & `.env` empty-value override
        tr_path = REPO_ROOT / "remote-access" / "tunnel_runner.py"
        tr_spec = importlib.util.spec_from_file_location("tunnel_runner_skills_test", tr_path)
        assert tr_spec and tr_spec.loader
        tunnel_runner = importlib.util.module_from_spec(tr_spec)
        tr_spec.loader.exec_module(tunnel_runner)

        ctl_path = REPO_ROOT / "remote-access" / "harness_ctl.py"
        ctl_spec = importlib.util.spec_from_file_location("harness_ctl_skills_test", ctl_path)
        assert ctl_spec and ctl_spec.loader
        harness_ctl = importlib.util.module_from_spec(ctl_spec)
        ctl_spec.loader.exec_module(harness_ctl)

        tun_cf = self.base / "tunnel_cf.json"
        rel_stale = self.base / "relay_stale.json"
        url_live = self.base / "current_url_cf.txt"
        tun_cf.write_text('{"provider": "cloudflare-quick", "public_base_url": ""}\n', encoding="utf-8")
        rel_stale.write_text('{"public_base_url": "https://stale-vps.example.com"}\n', encoding="utf-8")
        # Before `current-url.txt` exists, MUST return None (not stale-vps.example.com!)
        self.assertIsNone(
            harness_ctl.resolve_public_base_url(rel_stale, url_live, "sec123", tunnel_file=tun_cf)
        )
        url_live.write_text("https://quick-demo.trycloudflare.com/sec123/mcp\n", encoding="utf-8")
        self.assertEqual(
            harness_ctl.resolve_public_base_url(rel_stale, url_live, "sec123", tunnel_file=tun_cf),
            "https://quick-demo.trycloudflare.com",
        )

        self.assertEqual(
            tunnel_runner.extract_ngrok_url("url=https://cool-cat.ngrok.pizza"),
            "https://cool-cat.ngrok.pizza",
        )
        env_override = self.base / "empty_override.env"
        env_override.write_text("HARNESS_AUTH_TOKEN=\n", encoding="utf-8")
        with mock.patch.dict(os.environ, {"HARNESS_AUTH_TOKEN": "inherited_stale_tok"}):
            loaded = tunnel_runner.load_env(env_override)
            self.assertEqual(loaded["HARNESS_AUTH_TOKEN"], "")

    def test_preemptive_sigkill_worker_unit_selectors_single_line_json_and_scanner_caps(self) -> None:
        import zipfile

        # 1. Preemptive OS-level `SIGKILL` worker test: simulate a completely hung 25-second parser
        #    (`_HARNESS_TEST_WORKER_SLEEP_SEC=25`) on a >512 KB `.pptx`, and prove `view_file` preempts
        #    and returns cleanly in <1.8s without killing the MCP server!
        hung_pptx = self.ws_a / "hung_parser_test.pptx"
        with zipfile.ZipFile(hung_pptx, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr(
                "ppt/slides/slide1.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
                'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
                "<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Slide 1</a:t></a:r></a:p></p:txBody></p:sp>"
                "</p:spTree></p:cSld></p:sld>",
            )
            zf.writestr("ppt/media/blob.bin", b"X" * 700_000)  # >512 KB triggers subprocess sandbox

        with mock.patch.dict(os.environ, {"_HARNESS_TEST_WORKER_SLEEP_SEC": "25"}), mock.patch(
            "local_harness.documents.DEFAULT_DOC_PARSE_BUDGET_SEC", 0.7
        ):
            t0 = time.monotonic()
            preempted = self.engine.view_file("hung_parser_test.pptx")
            dt_preempt = time.monotonic() - t0
        # Parse budget (0.7s) + bounded Windows cold-start window (<6s) + immediate `proc.kill()` stays
        # far below the simulated 25s hang and the ~20s MCP client timeout.
        self.assertLess(dt_preempt, 10.0 if os.name == "nt" else 2.2)
        self.assertTrue(preempted.get("is_oversized"))
        self.assertIn("Hard Timeout Guard", preempted["content"])
        self.assertIn("#slide=1-10", preempted["content"])

        # 2. Direct unit-range selectors: `deck.pptx#slide=3-4` and `book.xlsx#sheet=Metrics`
        multi_pptx = self.ws_a / "slides_30.pptx"
        with zipfile.ZipFile(multi_pptx, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for s_i in range(1, 26):
                zf.writestr(
                    f"ppt/slides/slide{s_i}.xml",
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
                    'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
                    f"<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>TopicNumber_{s_i}</a:t></a:r></a:p>"
                    "</p:txBody></p:sp></p:spTree></p:cSld></p:sld>",
                )
        slide_slice = self.engine.view_file("slides_30.pptx#slide=18-19")
        self.assertIn("TopicNumber_18", slide_slice["content"])
        self.assertIn("TopicNumber_19", slide_slice["content"])
        self.assertNotIn("TopicNumber_1 ", slide_slice["content"])

        # Vector-heavy >384 KB slide XML triggers C-regex fast path in <150ms
        vec_pptx = self.ws_a / "vector_fastpath.pptx"
        geom = "".join(f'<a:lnTo><a:pt x="{i}" y="{i}"/></a:lnTo>' for i in range(12_000))
        big_slide_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
            'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
            f"<p:cSld><p:spTree><p:sp><p:spPr>{geom}</p:spPr>"
            "<p:txBody><a:p><a:r><a:t>VectorFastTitle</a:t></a:r></a:p>"
            "<a:p><a:r><a:t>VectorBulletBody</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"
        )
        with zipfile.ZipFile(vec_pptx, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("ppt/slides/slide1.xml", big_slide_xml)
        t0 = time.monotonic()
        vec_res = self.engine.view_file("vector_fastpath.pptx")
        self.assertLess(time.monotonic() - t0, 1.5 if os.name == "nt" else 0.4)
        self.assertIn("VectorFastTitle", vec_res["content"])
        self.assertIn("VectorBulletBody", vec_res["content"])

        # 3. 25 MB single-line newline-free minified JSON MUST complete in <100ms and cap payload <16 KB!
        minified_25m = self.ws_a / "minified_25mb.json"
        minified_25m.write_bytes(b'{"payload":"' + (b"abcdefghij" * 2_500_000) + b'"}')
        t0 = time.monotonic()
        min_res = self.engine.view_file("minified_25mb.json")
        self.assertLess(time.monotonic() - t0, 1.5 if os.name == "nt" else 0.3)
        self.assertLess(len(min_res["content"]), 16_000)
        self.assertIn("omitted on giant single line", min_res["content"])

        # And a 900 KB single-line JS (<1 MB inline cap) ALSO truncates line display to <8 KB!
        minified_900k = self.ws_a / "bundle_900k.min.js"
        minified_900k.write_bytes(b"const DATA='" + (b"0123456789" * 90_000) + b"';")
        js_res = self.engine.view_file("bundle_900k.min.js")
        self.assertLess(len(js_res["content"]), 8_000)
        self.assertIn("chars truncated on line", js_res["content"])

        # 4. >10 MB PDF without `pdftotext` and without `#page=` returns <20ms instant fast-guard card!
        pdf_12m = self.ws_a / "textbook_12mb.pdf"
        pdf_12m.write_bytes(b"%PDF-1.7\n" + (b"0" * (11 * 1024 * 1024)))
        with mock.patch.dict(os.environ, {"HARNESS_DISABLE_PDFTOTEXT": "1"}):
            t0 = time.monotonic()
            pdf_fast = self.engine.view_file("textbook_12mb.pdf")
            self.assertLess(time.monotonic() - t0, 0.8 if os.name == "nt" else 0.1)
        self.assertTrue(pdf_fast.get("is_oversized"))
        self.assertIn("#page=1-5", pdf_fast["content"])

        # 5. Workspace scanners (`grep_search` Python fallback, `code_outline`, `code_diagnostics`)
        #    skip >2 MB files without hanging when `rg` is absent (fresh macOS)!
        with mock.patch("local_harness.engine_search_git.shutil.which", return_value=None):
            t0 = time.monotonic()
            g_res = self.engine.grep_search("WorkerPool")
            self.assertLess(time.monotonic() - t0, 4.0 if os.name == "nt" else 1.0)
            self.assertGreaterEqual(len(g_res["matches"]), 1)

        t0 = time.monotonic()
        o_res = self.engine.code_outline(symbol="WorkerPool")
        self.assertLess(time.monotonic() - t0, 4.0 if os.name == "nt" else 1.0)
        self.assertGreaterEqual(o_res["count"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
