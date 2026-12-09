import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from analyzer import analyze
from auditor.report import write_static_report


def dex_method(class_name, name, *rows):
    method = Mock()
    method.get_class_name.return_value = class_name
    method.get_name.return_value = name
    method.get_descriptor.return_value = "()V"
    method.get_instructions_idx.side_effect = lambda: iter([
        (offset, Mock(**{"get_name.return_value": opcode, "get_output.return_value": operands}))
        for offset, opcode, operands in rows
    ])
    return method


class StaticDexEvidenceTests(unittest.TestCase):
    def test_analyzer_records_selected_getter_and_serializer_instructions(self):
        handler = "Lorg/example/app/Handler;"
        getter = "v0, v2, Landroid/os/Bundle;->getString(Ljava/lang/String;)Ljava/lang/String;"
        method = dex_method(handler, "onMessageReceived",
                            (0, "const-string", 'v1, "message_body"'),
                            (4, "move-object", "v2, v1"),
                            (6, "invoke-virtual", getter),
                            (12, "return-void", ""))
        serializer = "Lorg/example/app/Payload$$serializer;"
        initializer = dex_method(serializer, "<clinit>",
                                 (0, "const-string", 'v0, "message_body"'),
                                 (4, "const-string/jumbo", 'v1, "title"'))
        classes = [
            Mock(**{"get_name.return_value": handler, "get_methods.return_value": [method]}),
            Mock(**{"get_name.return_value": serializer, "get_methods.return_value": [initializer]}),
        ]
        apk = Mock(**{"get_package.return_value": "org.example.app",
                      "get_app_name.return_value": "Example",
                      "get_androidversion_name.return_value": "1",
                      "get_all_dex.return_value": [b"mock-dex"]})
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            apk_path = folder / "test.apk"
            apk_path.touch()
            with patch("analyzer.load_apk", return_value=(apk, apk_path)), \
                    patch("analyzer.find_handlers", return_value=["org.example.app.Handler"]), \
                    patch("analyzer.DEX", return_value=Mock(**{"get_classes.return_value": classes})):
                result = analyze(apk_path, {})

            body, title = result["keys"]
            self.assertEqual((body["key"], body["found_in"]), ("message_body", handler + " onMessageReceived"))
            self.assertEqual(body["dex_evidence"], {
                "class": handler, "method": "onMessageReceived", "descriptor": "()V",
                "instructions": [
                    {"offset": 0, "opcode": "const-string", "operands": 'v1, "message_body"'},
                    {"offset": 6, "opcode": "invoke-virtual", "operands": getter},
                ],
            })
            self.assertEqual((title["key"], title["found_in"]), ("title", serializer))
            self.assertEqual(title["dex_evidence"]["method"], "<clinit>")
            self.assertEqual(title["dex_evidence"]["instructions"], [
                {"offset": 4, "opcode": "const-string/jumbo", "operands": 'v1, "title"'},
            ])

            static_path = folder / "static.json"
            static_path.write_text(json.dumps(result), encoding="utf-8")
            html = write_static_report(folder, static_path)
            self.assertEqual(html.count("<details><summary>View code evidence</summary>"), 2)
            self.assertIn("Selected DEX bytecode instructions", html)
            self.assertIn("0x6: invoke-virtual", html)
            self.assertIn("&lt;clinit&gt;()V", html)
            self.assertNotIn("<clinit>", html)

    def test_report_escapes_all_dex_fields_and_handles_unavailable_offsets(self):
        from auditor.html_report import static_code_location

        html = static_code_location({
            "raw": "<raw>", "dex_evidence": {
                "class": "<class>", "method": "<method>", "descriptor": "<descriptor>",
                "instructions": [{"opcode": "<opcode>", "operands": "<img src=x>"}],
            },
        })
        for value in ("raw", "class", "method", "descriptor", "opcode", "img src=x"):
            self.assertIn(f"&lt;{value}&gt;", html)
            self.assertNotIn(f"<{value}>", html)
        self.assertNotIn("0x", html)
