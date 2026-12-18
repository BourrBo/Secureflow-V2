from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_production_compose_requires_caddyfile_and_sets_volume_ownership():
    compose = yaml.safe_load((ROOT / "docker-compose.prod.yml").read_text())
    caddy = compose["services"]["caddy"]
    backend = compose["services"]["backend"]
    caddyfile_mount = next(
        mount
        for mount in caddy["volumes"]
        if isinstance(mount, dict) and mount.get("target") == "/etc/caddy/Caddyfile"
    )
    init = compose["services"]["caddy-volume-init"]

    assert caddyfile_mount["source"] == "./Caddyfile"
    assert caddyfile_mount["bind"]["create_host_path"] is False
    assert caddyfile_mount["read_only"] is True
    assert all(
        not (isinstance(mount, str) and "Caddyfile.example" in mount)
        for mount in caddy["volumes"]
    )

    assert init["user"] == "0:0"
    assert init["command"] == [
        "chown",
        "-R",
        "10001:10001",
        "/data",
        "/config",
    ]
    assert init["network_mode"] == "none"
    assert init["cap_drop"] == ["ALL"]
    assert init["cap_add"] == ["CHOWN"]
    assert caddy["depends_on"]["caddy-volume-init"]["condition"] == (
        "service_completed_successfully"
    )

    assert caddy["read_only"] is True
    assert caddy["cap_drop"] == ["ALL"]
    assert caddy["cap_add"] == ["NET_BIND_SERVICE"]
    assert "no-new-privileges:true" in caddy["security_opt"]
    assert caddy["ports"] == ["80:80", "443:443"]
    assert "ports" not in backend
    assert backend["environment"] == ["PORT=8000", "APP_ENV=production"]


def test_caddy_example_is_ascii_template_and_image_runs_non_root():
    template = (ROOT / "Caddyfile.example").read_bytes()
    dockerfile = (ROOT / "backend" / "Caddy.Dockerfile").read_text()

    assert template.decode("utf-8").isascii()
    assert b"Template only" in template
    assert "FROM caddy:2.10.2-alpine@sha256:" in dockerfile
    assert "chown -R 10001:10001 /data /config /tmp" in dockerfile
    assert "USER 10001:10001" in dockerfile
    assert "request>uri delete" in template.decode("utf-8")
    assert "request>headers>X-Api-Key delete" in template.decode("utf-8")
