"""Unit tests for job zip files."""

import bz2
import gzip
import io
import json
import os
import tempfile
import unittest
import zipfile
from unittest import mock

import pytest

from app.dalton import ensure_pcap_extension


@pytest.mark.usefixtures("client")
class TestJobZip(unittest.TestCase):
    """Test that submitted files can't control the job page.

    Issue #269
    """

    def setUp(self):
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        self.job_path = os.path.join(tmpdir.name, "jobs")
        os.makedirs(self.job_path)
        redis = mock.Mock()
        redis.smembers.return_value = ["sensor1"]
        redis.get.side_effect = lambda key: {"sensor1-tech": "zeek/7.0.11"}.get(key)
        for target, value in (
            ("JOB_STORAGE_PATH", self.job_path),
            ("TEMP_STORAGE_PATH", os.path.join(tmpdir.name, "tmp")),
            ("get_redis", mock.Mock(return_value=redis)),
            ("clear_old_agents", mock.Mock()),
        ):
            patcher = mock.patch(f"app.dalton.{target}", value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _submit(self, filename, contents, **form):
        return self.client.post(
            "/dalton/coverage/summary",
            data={
                "sensor_tech": "zeek/7.0.11",
                "coverage-pcap0": (io.BytesIO(contents), filename),
                **form,
            },
        )

    def test_ensure_pcap_extension(self):
        for filename in ("a.pcap", "a.pcapng", "a.cap", "a.PCAP"):
            self.assertEqual(ensure_pcap_extension(filename), filename)
        self.assertEqual(ensure_pcap_extension("a"), "a.pcap")
        self.assertEqual(ensure_pcap_extension("manifest.json"), "manifest.json.pcap")

    def test_compressed_file_cannot_pose_as_manifest(self):
        for ext, compress in (("gz", gzip.compress), ("bz2", bz2.compress)):
            with self.subTest(ext=ext):
                res = self._submit(f"manifest.json.{ext}", compress(b'{"id": "evil"}'))
                self.assertEqual(res.status_code, 302)
                jid = res.headers["Location"].split("/")[-1]
                with zipfile.ZipFile(os.path.join(self.job_path, f"{jid}.zip")) as zf:
                    self.assertEqual(
                        sorted(zf.namelist()), ["manifest.json", "manifest.json.pcap"]
                    )
                    self.assertEqual(json.loads(zf.read("manifest.json"))["id"], jid)

    def test_rejected_job_does_not_leave_zip(self):
        # "optionProdRuleset" without "prod_ruleset" is an error
        res = self._submit("test.pcap", b"pcap", optionProdRuleset="on")
        self.assertIn(b"No defined ruleset provided.", res.data)
        self.assertEqual(os.listdir(self.job_path), [])

    def test_job_page_attribute_injection(self):
        jid = "0123456789abcdef"
        manifest = {
            "id": "x onfocus=alert(1) autofocus=",
            "sensor-tech": "zeek/7.0.11",
            "custom-rules": False,
        }
        with zipfile.ZipFile(os.path.join(self.job_path, f"{jid}.zip"), "w") as zf:
            zf.writestr("manifest.json", json.dumps(manifest))
        res = self.client.get(f"/dalton/coverage/job/{jid}")
        self.assertEqual(res.status_code, 200)
        self.assertIn(
            b'id="job-zip" readonly="readonly" value="x onfocus=alert(1) autofocus=.zip">',
            res.data,
        )
