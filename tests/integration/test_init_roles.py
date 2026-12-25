"""scripts/init-roles.sh refuses a password that is used twice (M0.1)."""

import itertools
import os
import secrets
import subprocess
from pathlib import Path

import pytest
from conftest import (
    HOST_VARIABLES,
    PASSWORD_VARIABLES,
    PROJECT_PATTERN,
    ROOT,
    HiddenEnvironment,
    free_loopback_port,
    remove_project,
    resolved_volume_name,
    run_child,
    run_docker,
)

SCRIPT = ROOT / "scripts" / "init-roles.sh"
# The system bash: 3.2 on macOS, the oldest the script has to run on.
BASH = "/bin/bash"


def run_script(
    tmp_path: Path, passwords: dict[str, str], *options: str
) -> tuple[subprocess.CompletedProcess[str], bool]:
    """Run the script with a stub psql. Also returns whether psql was called."""
    marker = tmp_path / "psql-called"
    stub = tmp_path / "psql"
    stub.write_text('#!/bin/sh\n: > "$PSQL_MARKER"\ncat > /dev/null\n')
    stub.chmod(0o755)
    environment = HiddenEnvironment(passwords)
    environment.update(PATH=f"{tmp_path}:/usr/bin:/bin", PSQL_MARKER=str(marker))
    result = run_child([BASH, *options, str(SCRIPT)], environment, 30)
    return result, marker.exists()


def random_passwords() -> HiddenEnvironment:
    return HiddenEnvironment(
        {name: secrets.token_urlsafe(24) for name in PASSWORD_VARIABLES}
    )


def assert_rejected(
    output: str, passwords: dict[str, str], pairs: list[tuple[str, str]]
) -> None:
    # First, by name and without a traceback, which would print the output.
    leaked = [name for name, value in passwords.items() if value in output]
    if leaked:
        pytest.fail(f"password values in the output: {leaked}", pytrace=False)
    reported = [
        pair
        for pair in itertools.combinations(PASSWORD_VARIABLES, 2)
        if any(
            all(name in line.split() for name in pair) for line in output.split("\n")
        )
    ]
    assert reported == pairs, output


@pytest.mark.parametrize(
    "duplicated",
    [
        *itertools.combinations(PASSWORD_VARIABLES, 2),
        PASSWORD_VARIABLES[:3],
        PASSWORD_VARIABLES,
    ],
    ids="-".join,
)
def test_duplicate_passwords_are_rejected(
    tmp_path: Path, duplicated: tuple[str, ...]
) -> None:
    passwords = random_passwords()
    passwords.update({name: passwords[duplicated[0]] for name in duplicated})

    result, psql_called = run_script(tmp_path, passwords)

    assert result.returncode != 0
    assert not psql_called
    assert_rejected(
        result.stdout + result.stderr,
        passwords,
        list(itertools.combinations(duplicated, 2)),
    )
    assert result.stdout == ""


@pytest.mark.parametrize(
    "values",
    [
        # Each pattern would match an earlier value if it were compared unquoted.
        ("a", "b", "?", "[ab]", "a*", "*"),
        ("*", "?", "[ab]", "a*", "b", "a"),
        ("Secret", "secret", "secret ", " secret", r"sec\ret", "$secret"),
    ],
    ids=["globs-last", "globs-first", "near-misses"],
)
def test_distinct_passwords_reach_psql(tmp_path: Path, values: tuple[str, ...]) -> None:
    passwords = dict(zip(PASSWORD_VARIABLES, values, strict=True))

    result, psql_called = run_script(tmp_path, passwords)

    assert result.returncode == 0, result.stderr
    assert psql_called


def test_shell_tracing_does_not_print_passwords(tmp_path: Path) -> None:
    passwords = random_passwords()
    passwords["ANALYST_READER_PASSWORD"] = passwords["COMMANDER_READER_PASSWORD"]

    result, _ = run_script(tmp_path, passwords, "-x")

    output = result.stdout + result.stderr
    pair = ("ANALYST_READER_PASSWORD", "COMMANDER_READER_PASSWORD")
    assert_rejected(output, passwords, [pair])


@pytest.mark.parametrize("missing", PASSWORD_VARIABLES)
def test_a_missing_password_is_rejected(tmp_path: Path, missing: str) -> None:
    passwords = random_passwords()
    del passwords[missing]

    result, psql_called = run_script(tmp_path, passwords)

    assert result.returncode != 0
    assert not psql_called
    assert missing in result.stderr


def test_first_boot_fails_on_duplicate_passwords(tmp_path: Path) -> None:
    """The real image, in its own Compose project, removed afterwards."""
    project = f"vulnorrery-test-{secrets.token_hex(8)}"
    assert PROJECT_PATTERN.fullmatch(project)
    env_file = tmp_path / "empty.env"
    env_file.touch()
    environment = HiddenEnvironment(
        {name: os.environ[name] for name in HOST_VARIABLES if name in os.environ}
    )
    environment.update(random_passwords())
    duplicated = ("ANALYST_READER_PASSWORD", "COMMANDER_READER_PASSWORD")
    environment[duplicated[1]] = environment[duplicated[0]]
    environment.update(
        POSTGRES_PORT=str(free_loopback_port()), POSTGRES_DB="vulnorrery"
    )
    compose = [
        "docker",
        "compose",
        "--file",
        str(ROOT / "docker-compose.yml"),
        "--project-name",
        project,
        "--env-file",
        str(env_file),
    ]
    run_docker(["docker", "version", "--format", "{{.Server.Version}}"], environment)
    volume = resolved_volume_name(compose, environment)
    if volume != f"{project}_pgdata":
        pytest.fail(f"refusing to start: the volume is {volume!r}", pytrace=False)
    try:
        # The long limit allows for a first image pull.
        up = run_child(
            [*compose, "up", "--detach", "--wait", "--wait-timeout", "120"],
            environment,
            600,
        )
        assert up.returncode != 0
        container = run_docker(
            [*compose, "ps", "--all", "--quiet", "postgres"], environment
        ).strip()
        assert container
        assert run_docker(["docker", "wait", container], environment).strip() != "0"
        logs = run_child([*compose, "logs", "--no-color", "postgres"], environment, 60)
        assert logs.returncode == 0
        output = logs.stdout + logs.stderr
        passwords = HiddenEnvironment(
            {name: environment[name] for name in PASSWORD_VARIABLES}
        )
        assert_rejected(output, passwords, [duplicated])
        assert "CREATE ROLE" not in output
    finally:
        remove_project(project, compose, environment)
