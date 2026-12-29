"""Unit tests for custom Zeek scripts."""

import io
import json
import os
import tempfile
import unittest
import zipfile
from unittest import mock

import pytest

from app.dalton import remove_shared_custom_zeek_scripts


@pytest.mark.usefixtures("client")
class TestCustomZeekScripts(unittest.TestCase):
    """Test that custom Zeek scripts are opt-in and scoped to a single job.

    Issue #267
    """

    def setUp(self):
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        self.job_path = os.path.join(tmpdir.name, "jobs")
        self.script_path = os.path.join(tmpdir.name, "zeek")
        os.makedirs(self.job_path)
        os.makedirs(self.script_path)
        self.redis = mock.Mock()
        self.redis.smembers.return_value = ["sensor1"]
        self.redis.get.side_effect = lambda key: {"sensor1-tech": "zeek/7.0.11"}.get(
            key
        )
        for target, value in (
            ("JOB_STORAGE_PATH", self.job_path),
            ("SCRIPT_STORAGE_PATH", self.script_path),
            ("TEMP_STORAGE_PATH", os.path.join(tmpdir.name, "tmp")),
            ("get_redis", mock.Mock(return_value=self.redis)),
            ("clear_old_agents", mock.Mock()),
        ):
            self._patch(target, value)

    def _patch(self, target, value):
        patcher = mock.patch(f"app.dalton.{target}", value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _submit(self, **form):
        return self.client.post(
            "/dalton/coverage/summary",
            data={
                "sensor_tech": "zeek/7.0.11",
                "coverage-pcap0": (io.BytesIO(b"pcap"), "test.pcap"),
                **form,
            },
        )

    def _submit_ok(self, **form):
        """submit a job and return the names in the job zip file and the manifest"""
        res = self._submit(**form)
        self.assertEqual(res.status_code, 302)
        jid = res.headers["Location"].split("/")[-1]
        with zipfile.ZipFile(os.path.join(self.job_path, f"{jid}.zip")) as zf:
            contents = {name: zf.read(name) for name in zf.namelist()}
        return contents, json.loads(contents["manifest.json"])

    def test_disabled_by_default(self):
        for form in (
            {"optionCustomScript": "script", "custom_script": "evil"},
            {
                "optionCustomScriptfile": "scriptfile",
                "zeek-custom": (io.BytesIO(b"evil"), "evil.zeek"),
            },
        ):
            with self.subTest(form=form):
                res = self._submit(**form)
                self.assertIn(b"Custom Zeek scripts are not enabled", res.data)
                self.assertEqual(os.listdir(self.script_path), [])
                self.assertEqual(os.listdir(self.job_path), [])
                self.redis.rpush.assert_not_called()

    def test_disabled_allows_jobs_without_scripts(self):
        contents, manifest = self._submit_ok()
        self.assertEqual(sorted(contents), ["manifest.json", "test.pcap"])
        self.assertFalse(manifest["custom-script-file"])
        self.assertFalse(manifest["custom-script-write"])

    def test_enabled_scripts_only_in_job(self):
        self._patch("ENABLE_CUSTOM_ZEEK_SCRIPTS", True)
        contents, manifest = self._submit_ok(
            **{
                "optionCustomScript": "script",
                "custom_script": "written",
                "optionCustomScriptfile": "scriptfile",
                "zeek-custom": (io.BytesIO(b"uploaded"), "my.zeek"),
            }
        )
        self.assertEqual(contents["uiwrite.zeek"], b"written")
        self.assertEqual(contents["uiupload.zeek"], b"uploaded")
        self.assertTrue(manifest["custom-script-file"])
        self.assertTrue(manifest["custom-script-write"])
        self.assertEqual(os.listdir(self.script_path), [])

        # not in the next job
        contents, _ = self._submit_ok()
        self.assertEqual(sorted(contents), ["manifest.json", "test.pcap"])

    def test_submission_page(self):
        res = self.client.get("/dalton/coverage/zeek/")
        self.assertNotIn(b'name="custom_script"', res.data)
        self._patch("ENABLE_CUSTOM_ZEEK_SCRIPTS", True)
        res = self.client.get("/dalton/coverage/zeek/")
        self.assertIn(b'name="custom_script"', res.data)

    def test_remove_shared_custom_zeek_scripts(self):
        for name in ("uiupload.zeek", "uiwrite.zeek", "admin.zeek"):
            open(os.path.join(self.script_path, name), "w").close()
        remove_shared_custom_zeek_scripts()
        self.assertEqual(os.listdir(self.script_path), ["admin.zeek"])
