from __future__ import annotations

import json
import subprocess
import unittest
from pathlib import Path

import yaml

CHART = Path(__file__).resolve().parents[1] / "helm/private-connector"


def render(*settings, release="test"):
    args = [
        "helm",
        "template",
        release,
        str(CHART),
        "--set",
        "connector.id=00000000-0000-0000-0000-000000000001",
        "--set",
        "connector.controlPlaneUrl=https://core.example.test",
        "--set",
        "connector.destinations.foo=https://foo.internal:8443",
    ]
    for setting in settings:
        args += ["--set", setting]
    return subprocess.run(args, text=True, capture_output=True, timeout=20)


class ChartTests(unittest.TestCase):
    def manifests(self, *settings, release="test"):
        result = render(*settings, release=release)
        self.assertEqual(result.returncode, 0, result.stderr)
        return {doc["kind"]: doc for doc in yaml.safe_load_all(result.stdout) if doc}

    def test_no_hosted_services_or_inbound_listener_and_scoped_secret(self):
        docs = self.manifests("enrollment.existingSecret=install-a")
        self.assertEqual(
            set(docs), {"Deployment", "ConfigMap", "PersistentVolumeClaim"}
        )
        deployment = docs["Deployment"]
        self.assertEqual(deployment["spec"]["replicas"], 1)
        self.assertEqual(deployment["spec"]["strategy"]["type"], "Recreate")
        pod = deployment["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        for container in pod["containers"] + pod["initContainers"]:
            self.assertFalse(container.get("ports"))
            self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])
            self.assertEqual(
                container["securityContext"]["capabilities"]["drop"], ["ALL"]
            )
        self.assertNotIn(
            "enrollment", [v["name"] for v in pod["containers"][0]["volumeMounts"]]
        )
        self.assertIn(
            "enrollment", [v["name"] for v in pod["initContainers"][0]["volumeMounts"]]
        )
        self.assertNotEqual(
            pod["containers"][0]["readinessProbe"]["exec"],
            pod["containers"][0]["livenessProbe"]["exec"],
        )
        config = json.loads(docs["ConfigMap"]["data"]["connector.json"])
        self.assertEqual(config["destinations"], {"foo": "https://foo.internal:8443"})
        self.assertNotIn("max_in_flight", config)
        self.assertEqual(
            docs["PersistentVolumeClaim"]["metadata"]["annotations"][
                "helm.sh/resource-policy"
            ],
            "keep",
        )

    def test_forward_proxy_is_optional_in_the_connector_config(self):
        def config(*settings):
            return json.loads(
                self.manifests(*settings)["ConfigMap"]["data"]["connector.json"]
            )

        default = config()
        self.assertNotIn("forward_proxy", default)
        self.assertNotIn("forward_proxy_credentials_file", default)
        proxy = "http://proxy.example:3128"
        self.assertEqual(
            config(f"connector.forwardProxy={proxy}")["forward_proxy"], proxy
        )
        self.assertNotEqual(
            render(
                "connector.forwardProxy=http://user:secret@proxy.example"
            ).returncode,
            0,
        )

    def test_existing_proxy_secret_is_available_for_enrollment_and_renewal(self):
        setting = "connector.forwardProxyCredentialsSecret=corporate-proxy"
        docs = self.manifests(
            "connector.forwardProxy=https://proxy.example:8443", setting
        )
        self.assertNotIn("Secret", docs)
        config = json.loads(docs["ConfigMap"]["data"]["connector.json"])
        pod = docs["Deployment"]["spec"]["template"]["spec"]
        volume = next(
            v
            for v in pod["volumes"]
            if v.get("secret", {}).get("secretName") == "corporate-proxy"
        )
        secret = volume["secret"]
        self.assertFalse(secret.get("optional", False))
        self.assertEqual(secret["defaultMode"], 0o440)
        (item,) = secret["items"]
        self.assertEqual(item["key"], "credentials.json")
        for container in pod["containers"] + pod["initContainers"]:
            mount = next(
                m for m in container["volumeMounts"] if m["name"] == volume["name"]
            )
            self.assertTrue(mount["readOnly"])
            self.assertEqual(
                Path(mount["mountPath"]) / item["path"],
                Path(config["forward_proxy_credentials_file"]),
            )
        missing_proxy = render(setting)
        self.assertNotEqual(missing_proxy.returncode, 0)
        self.assertIn("requires connector.forwardProxy", missing_proxy.stderr)

    def test_method_policy_reaches_connector_config(self):
        docs = self.manifests(
            "connector.blockedMethods[0]=DELETE", "connector.blockedMethods[1]=PATCH"
        )
        config = json.loads(docs["ConfigMap"]["data"]["connector.json"])
        self.assertEqual(config["blocked_methods"], ["DELETE", "PATCH"])
        invalid = render("connector.blockedMethods[0]=not a method")
        self.assertNotEqual(invalid.returncode, 0)

    def test_destination_url_forms_accept_the_same_schemes(self):
        for origin in ("http://internal", "https://internal"):
            with self.subTest(origin=origin):
                docs = self.manifests(
                    f"connector.destinations.foo={origin}",
                    f"connector.destinations.object.url={origin}",
                    f"connector.destinations.explicit-default.url={origin}",
                    "connector.destinations.explicit-default.tls_profile=default",
                )
                config = json.loads(docs["ConfigMap"]["data"]["connector.json"])
                self.assertEqual(
                    config["destinations"],
                    {
                        "foo": origin,
                        "object": {"url": origin},
                        "explicit-default": {"url": origin, "tls_profile": "default"},
                    },
                )

    def test_destination_tls_settings_require_https(self):
        for setting in ("tls_profile=tls10_aes_sha", "ca_file=onefs.pem"):
            with self.subTest(setting=setting):
                result = render(
                    "connector.destinations.nas.url=http://internal",
                    f"connector.destinations.nas.{setting}",
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("nas", result.stderr)

    def test_metadata_scan_destination_with_private_ca(self):
        docs = self.manifests(
            "connector.destinations.archive.url=https://archive:8888",
            "connector.destinations.archive.tls_profile=tls10_aes_sha",
            "connector.destinations.archive.ca_file=/run/guild/destination-cas/onefs.pem",
            "destinationCAs.existingConfigMap=nas-trust",
        )
        config = json.loads(docs["ConfigMap"]["data"]["connector.json"])
        destination = config["destinations"]["archive"]
        self.assertEqual(destination["url"], "https://archive:8888")
        self.assertEqual(destination["tls_profile"], "tls10_aes_sha")
        pod = docs["Deployment"]["spec"]["template"]["spec"]
        mounts = pod["containers"][0]["volumeMounts"]
        mount = next(m for m in mounts if m["name"] == "destination-cas")
        ca_directory = Path(mount["mountPath"])
        self.assertEqual(ca_directory / "onefs.pem", Path(destination["ca_file"]))
        for other in mounts:
            if other["name"] != mount["name"]:
                self.assertFalse(ca_directory.is_relative_to(other["mountPath"]))
        self.assertTrue(mount["readOnly"])
        self.assertIn(
            {"name": mount["name"], "configMap": {"name": "nas-trust"}}, pod["volumes"]
        )

    def test_absent_destination_cas_omits_volume_and_mount(self):
        # Helm removes a default key when overridden with null, as if upgrading
        # with reused values from a chart that did not define destinationCAs.
        docs = self.manifests("destinationCAs=null")
        pod = docs["Deployment"]["spec"]["template"]["spec"]
        self.assertNotIn(
            "destination-cas", [volume["name"] for volume in pod["volumes"]]
        )
        for container in pod["containers"] + pod["initContainers"]:
            self.assertNotIn(
                "destination-cas",
                [mount["name"] for mount in container["volumeMounts"]],
            )

    def test_destination_ca_is_mounted_read_only_for_forwarding(self):
        docs = self.manifests(
            "destinationCA.existingConfigMap=private-roots",
            "destinationCA.key=roots.pem",
        )
        config = json.loads(docs["ConfigMap"]["data"]["connector.json"])
        self.assertEqual(config["destination_ca"], "/etc/guild/destination-ca/ca.pem")
        pod = docs["Deployment"]["spec"]["template"]["spec"]
        mount = next(
            m
            for m in pod["containers"][0]["volumeMounts"]
            if m["name"] == "destination-ca"
        )
        self.assertTrue(mount["readOnly"])
        self.assertEqual(mount["mountPath"], "/etc/guild/destination-ca")
        volume = next(v for v in pod["volumes"] if v["name"] == "destination-ca")
        self.assertEqual(
            volume["configMap"],
            {
                "name": "private-roots",
                "items": [{"key": "roots.pem", "path": "ca.pem"}],
            },
        )

    def test_separate_tunnels_have_separate_storage_and_existing_claim_is_respected(
        self,
    ):
        first, second = self.manifests(release="one"), self.manifests(release="two")
        self.assertNotEqual(
            first["PersistentVolumeClaim"]["metadata"]["name"],
            second["PersistentVolumeClaim"]["metadata"]["name"],
        )
        reused = self.manifests("persistence.existingClaim=retained")
        self.assertNotIn("PersistentVolumeClaim", reused)
        volumes = reused["Deployment"]["spec"]["template"]["spec"]["volumes"]
        self.assertEqual(
            next(v for v in volumes if v["name"] == "identity")[
                "persistentVolumeClaim"
            ]["claimName"],
            "retained",
        )

    def test_digest_pinning_and_private_control_plane_ca(self):
        digest = "sha256:" + "a" * 64
        docs = self.manifests(
            f"image.digest={digest}", "controlPlaneCA.existingConfigMap=trust"
        )
        pod = docs["Deployment"]["spec"]["template"]["spec"]
        for container in pod["containers"] + pod["initContainers"]:
            self.assertTrue(container["image"].endswith("@" + digest))
        config = json.loads(docs["ConfigMap"]["data"]["connector.json"])
        self.assertEqual(config["control_plane_ca"], "/etc/guild/ca/ca.pem")

    def test_private_gateway_ca_is_explicit_and_mounted_read_only(self):
        docs = self.manifests(
            "gatewayCA.existingConfigMap=gateway-trust", "gatewayCA.key=root.pem"
        )
        config = json.loads(docs["ConfigMap"]["data"]["connector.json"])
        self.assertEqual(config["gateway_ca"], "/etc/guild/gateway-ca/ca.pem")
        self.assertNotIn("control_plane_ca", config)
        pod = docs["Deployment"]["spec"]["template"]["spec"]
        trust_volume = next(v for v in pod["volumes"] if v["name"] == "gateway-ca")
        self.assertEqual(
            trust_volume["configMap"],
            {
                "name": "gateway-trust",
                "items": [{"key": "root.pem", "path": "ca.pem"}],
            },
        )
        mounts = pod["containers"][0]["volumeMounts"]
        self.assertIn(
            {
                "name": "gateway-ca",
                "mountPath": "/etc/guild/gateway-ca",
                "readOnly": True,
            },
            mounts,
        )

    def test_unsafe_or_incomplete_values_are_rejected(self):
        for setting in (
            "connector.id=",
            "connector.controlPlaneUrl=http://core.test",
            "connector.controlPlaneUrl=https://core.test/api?region=us",
            "connector.controlPlaneUrl=https://core.test/api#fragment",
            "connector.destinations.foo=https://foo/path",
            "replicaCount=2",
            "enrollment.token=do-not-put-secrets-in-values",
            "connector.maxInFlight=0",
            "connector.maxInFlight=-1",
            "connector.maxInFlight=not-an-integer",
        ):
            with self.subTest(setting=setting):
                self.assertNotEqual(render(setting).returncode, 0)

    def test_chart_accepts_legacy_capacity_without_setting_the_runtime_limit(self):
        docs = self.manifests("connector.maxInFlight=128")
        config = json.loads(docs["ConfigMap"]["data"]["connector.json"])
        self.assertNotIn("max_in_flight", config)

    def test_chart_accepts_https_control_plane_api_base_path(self):
        docs = self.manifests(
            "connector.controlPlaneUrl=https://core.example.test/api/v2"
        )
        config = json.loads(docs["ConfigMap"]["data"]["connector.json"])
        self.assertEqual(
            config["control_plane_url"], "https://core.example.test/api/v2"
        )
