import asyncio
import unittest

from intune_mcp_server import mde


class FakeClient:
    def __init__(self):
        self.calls = []

    async def post(self, endpoint, **kwargs):
        self.calls.append(("POST", endpoint, kwargs))
        return {"Results": [{"DeviceId": "device-1"}]}

    async def request_resource(self, base_url, scope, method, endpoint, **kwargs):
        self.calls.append((method, base_url + endpoint, kwargs))
        if endpoint.startswith("/api/machines"):
            return {"value": [{"id": "device-1", "computerDnsName": "PC-ONE"}]}
        return {"value": []}


class MdeTests(unittest.TestCase):
    def run_async(self, coro):
        return asyncio.run(coro)

    def test_hunting_query_uses_graph(self):
        client = FakeClient()
        result = self.run_async(mde.hunting_query(client, "DeviceInfo | take 1"))
        self.assertEqual(result["Results"][0]["DeviceId"], "device-1")
        self.assertEqual(client.calls[0][0:2], ("POST", "/security/runHuntingQuery"))

    def test_machine_read_uses_graph_hunting(self):
        client = FakeClient()
        result = self.run_async(mde.get_machines(client, 25))
        self.assertEqual(result["Results"][0]["DeviceId"], "device-1")
        self.assertEqual(client.calls[0][0:2], ("POST", "/security/runHuntingQuery"))

    def test_write_requires_confirmation(self):
        client = FakeClient()
        result = self.run_async(mde.isolate_machine(client, "device-1", {"Comment": "test"}, False))
        self.assertEqual(result["status"], "confirmation_required")
        self.assertEqual(client.calls, [])

    def test_write_runs_only_after_confirmation(self):
        client = FakeClient()
        result = self.run_async(mde.isolate_machine(client, "device-1", {"Comment": "test", "IsolationType": "Full"}, True))
        self.assertTrue(result)
        self.assertEqual(client.calls[0][0], "POST")
        self.assertIn("/api/machines/device-1/isolate", client.calls[0][1])


if __name__ == "__main__":
    unittest.main()
