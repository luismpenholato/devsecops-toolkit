import subprocess


def run(cmd: str) -> None:
    # Intentional insecure pattern for Bandit fixtures (synthetic).
    subprocess.call(cmd, shell=True)
