"""A command that is shown keeps no password that was given to it, and a hostile one costs no time (G729)."""

from __future__ import annotations

import time

import pytest

from kube_noob.vuln.layers import instruction, masked

HIDES = [
    'curl -d {"username":"a","password":"S3cret"}',
    "DB_PASS=S3cret ./x",
    "x --pass S3cret",
    "keytool --storepass S3cret",
    "keytool -storepass S3cret -v",
    'curl -H "X-Api-Key: S3cret" u',
    "curl -H X-Api-Key: S3cret u",
    'curl -H "Authorization: Bearer S3cret" u',
    "curl -H Authorization: Bearer S3cret u",
    "docker login -u a -p S3cret r.io",
    "helm registry login -p S3cret",
    "oc login -p S3cret",
    "az login -p S3cret",
    "mongosh -p S3cret",
    "useradd -p S3cret bob",
    "unzip -P S3cret a.zip",
    "sqlcmd -P S3cret",
    "ldapsearch -w S3cret",
    "openssl -passin pass:S3cret",
    "htpasswd -b f user S3cret",
    'sh -c "echo root:S3cret | chpasswd"',
    "curl --proxy-user u:S3cret x",
    "redis-cli -aS3cret",
    "redis-cli -a S3cret ping",
    "curl -u 'user:S3 cret' x",
    'curl -u "user:S3cret 1" x',
    'sh -c "mysql -uroot -pS3cret -h db"',
    "mysql -u root -p S3cret db",
    "psql postgres://a:S3cret@db/x",
    "tool --db-token=S3cret",
    "tool --password S3cret --verbose",
    "curl -ubob:S3cret x",
    "sudo mysql --password=S3cret",
    "env PGPASSWORD=S3cret psql",
    "wget --http-password S3cret u",
    "x -Dspring.datasource.password=S3cret",
]
SHOWS = [
    "mkdir -p /opt/mysql && mysql --version",
    "java -Dauth.config=/etc/auth.yaml",
    "nc -u host:80",
    "docker run -p 80:80 nginx",
    "kubectl get secret my-token",
    "x --token-file /a/b",
    "docker login --password-stdin r.io",
    "cp -p a b",
    "tar -C / -xf x.tgz",
    "ps -u root",
    "curl https://x:8443/a",
    "grep -w foo bar",
    'sh -c "cat /etc/passwd"',
    "apk add curl",
    "mysql -h db -u root",
    "mount -t tokenfs",
]


@pytest.mark.parametrize("command", HIDES)
def test_a_password_is_not_shown(command: str) -> None:
    said = masked(command)
    assert (
        "S3" not in said
        and 'cret"' not in said
        and not said.endswith("cret")
        and said.split()[0] == command.split(maxsplit=1)[0].replace("S3cret", "****")
    )


@pytest.mark.parametrize("command", SHOWS)
def test_what_is_no_password_is_shown(command: str) -> None:
    assert masked(command) == command


@pytest.mark.parametrize("part", ["a", "-", "a.", "passw", '"', "'a", "a b", "pass:", "--pass ", "a=", '{"', "://a:"])
def test_a_long_command_costs_no_time(part: str) -> None:
    """Any program in a pod can have such a command line, and the report is made of it."""
    began = time.process_time()
    masked(part * 8000)
    instruction(part * 8000)
    assert time.process_time() - began < 2
