import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest

import requests
from phe import paillier

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.append(ROOT)

from organization.client import submit_logs
from organization.hashing import hash_ip


class TestApiIntegration(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        cls.url = f"http://127.0.0.1:{port}"
        cls.env = dict(os.environ, CTI_PORT=str(port), CTI_HOST="127.0.0.1",
                       CTI_MIN_CONTRIBUTORS="3", CTI_KEYS_DIR=cls.directory.name,
                       CTI_STATE_PATH=os.path.join(cls.directory.name, "state.json"))
        subprocess.run([sys.executable, "setup_secrets.py"], cwd=ROOT, env=cls.env,
                       check=True, stdout=subprocess.DEVNULL)
        with open(os.path.join(cls.directory.name, "server_secrets.json")) as f:
            cls.viewer = {"X-API-Key": json.load(f)["viewer_api_key"]}
        with open(os.path.join(cls.directory.name, "org_secrets.json")) as f:
            cls.org_secrets = json.load(f)
        cls.start_server()

    @classmethod
    def start_server(cls):
        cls.server = subprocess.Popen([sys.executable, "main.py"], cwd=ROOT, env=cls.env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(300):
            if cls.server.poll() is not None:
                raise RuntimeError("Server exited during startup.")
            try:
                requests.get(f"{cls.url}/public_key", timeout=1)
                return
            except requests.exceptions.ConnectionError:
                time.sleep(0.1)
        raise RuntimeError("Server did not start.")

    @classmethod
    def stop_server(cls):
        cls.server.terminate()
        cls.server.wait()

    @classmethod
    def tearDownClass(cls):
        cls.stop_server()
        cls.directory.cleanup()

    def results(self):
        response = requests.get(f"{self.url}/results", headers=self.viewer, timeout=30)
        self.assertEqual(response.status_code, 200)
        return response.json()

    def test_full_workflow(self):
        org_keys = self.org_secrets["org_api_keys"]
        secret = self.org_secrets["sharing_secret"]

        # Authentication
        self.assertEqual(requests.get(f"{self.url}/results").status_code, 401)
        wrong = {"X-API-Key": org_keys["org1"]}
        self.assertEqual(requests.get(f"{self.url}/results", headers=wrong).status_code, 401)
        self.assertEqual(requests.post(f"{self.url}/upload", json={"data": {}}).status_code, 401)

        # Invalid uploads
        n = requests.get(f"{self.url}/public_key").json()["n"]
        good = paillier.PaillierPublicKey(n).encrypt(1).ciphertext()
        ioc = "a" * 64
        for data in ({}, {"8.8.8.8": (n, good)}, {ioc: (n + 2, good)}, {ioc: (n, 0)}, {ioc: (n, n)}):
            response = requests.post(f"{self.url}/upload", json={"data": data},
                                     headers={"X-API-Key": org_keys["org1"]})
            self.assertEqual(response.status_code, 400, list(data))

        # CORS for the dashboard
        response = requests.options(f"{self.url}/results", headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "x-api-key",
        })
        self.assertEqual(response.headers.get("access-control-allow-origin"),
                         "http://localhost:5173")

        # Nothing is released until three organizations have contributed,
        # and the pending batch survives a server restart.
        for org in ("org1", "org2"):
            submit_logs(os.path.join(ROOT, "data", f"{org}_logs.csv"), self.url,
                        org_keys[org], secret)
        self.assertEqual(self.results()["results"], {})
        self.assertEqual(self.results()["pending_contributors"], 2)

        self.stop_server()
        self.start_server()

        submit_logs(os.path.join(ROOT, "data", "org3_logs.csv"), self.url,
                    org_keys["org3"], secret)
        expected = {"8.8.8.8": 5, "1.1.1.1": 3, "203.0.113.7": 3,
                    "5.5.5.5": 1, "198.51.100.5": 1}
        self.assertEqual(self.results()["results"],
                         {hash_ip(ip, secret): count for ip, count in expected.items()})

        threats = self.results()["threats"]
        for ip, organizations, severity in (("8.8.8.8", 3, "high"), ("1.1.1.1", 2, "medium"),
                                            ("5.5.5.5", 1, "low")):
            self.assertEqual(threats[hash_ip(ip, secret)],
                             {"organizations": organizations, "severity": severity})


if __name__ == "__main__":
    unittest.main()
